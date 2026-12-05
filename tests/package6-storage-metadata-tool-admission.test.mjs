import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {assertP6StorageMetadataToolAdmission as admit,P6_METADATA_ADMITTED_TOOLS as pins,buildP6StorageMetadataToolAdmissionSource as build} from '../tools/package6-storage-metadata-tool-admission.mjs';
function fixture(){
  const rows=new Map(),data=new Map(),reads=[],hashes=new Map();
  const stat=(kind,size)=>({uid:0n,mode:kind==='link'?0o777n:0o755n,size:BigInt(size),ino:1n,dev:1n,mtimeNs:1n,ctimeNs:1n,isFile:()=>kind==='file',isDirectory:()=>kind==='dir',isSymbolicLink:()=>kind==='link'});
  for(const path of ['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin','/usr/lib/google-cloud-sdk/lib','/usr/bin'])rows.set(path,stat('dir',1));
  for(const path of ['/bin','/bin/sh'])rows.set(path,stat('link',1));
  for(const path of ['/home/jvpanettiere/.config','/home/jvpanettiere/.config/gcloud'])rows.set(path,{...stat('dir',1),uid:1000n});
  for(const pin of pins){const bytes=pin.path.endsWith('/VERSION')?Buffer.from('592.0.0\n'):{byteLength:pin.bytes};rows.set(pin.path,stat('file',pin.bytes));data.set(pin.path,bytes);hashes.set(bytes,pin.sha256);}
  const io={lstatSync:path=>{if(!rows.has(path))throw 0;return {...rows.get(path)};},realpathSync:path=>path==='/bin'?'/usr/bin':path==='/bin/sh'?'/usr/bin/bash':path,
    readFileSync:path=>{reads.push(path);if(!data.has(path))throw 0;return data.get(path);}};
  return {rows,data,hashes,reads,io,options:{io,hash:bytes=>hashes.get(bytes),uid:1000}};
}
test('admission reuses exact seven observed fingerprints without source publication, SDK execution or qualification credit',()=>{
  const f=fixture(),out=admit(f.options);assert.deepEqual(f.reads,pins.map(x=>x.path));
  assert.equal(out.status,'PINNED_VENDOR_TOOLS_ADMITTED');assert.equal(out.executionAuthorized,false);assert.equal(out.runtimeQualified,false);assert.equal(out.credentialOperations,0);
  assert.equal(JSON.stringify(out).includes('sourceGzipBase64'),false);assert.ok(Object.isFrozen(out));
});
test('any of seven drifted files, unsafe owner/link, version or parent race fails fixed',()=>{
  for(const pin of pins){const f=fixture();f.hashes.set(f.data.get(pin.path),'f'.repeat(64));assert.throws(()=>admit(f.options),/^Error: P6_METADATA_TOOL_ADMISSION_DENIED$/);}
  for(const change of [f=>f.options.uid=0,f=>f.rows.get('/home/jvpanettiere/.config/gcloud').uid=0n,f=>f.rows.get('/home/jvpanettiere/.config').mode=0o777n,
    f=>f.rows.get('/usr/bin/bash').uid=1000n,f=>f.io.realpathSync=path=>path==='/bin'?'/usr/bin':path==='/bin/sh'?'/usr/bin/dash':path,
    f=>{const bytes=Buffer.from('593.0.0\n');f.data.set('/usr/lib/google-cloud-sdk/VERSION',bytes);f.hashes.set(bytes,pins[5].sha256);},
    f=>{const read=f.io.readFileSync;f.io.readFileSync=path=>{const bytes=read(path);if(path.endsWith('gcloud.py'))f.rows.get('/usr/lib').ino++;return bytes;};}]){
    const f=fixture();change(f);assert.throws(()=>admit(f.options),/^Error: P6_METADATA_TOOL_ADMISSION_DENIED$/);
  }
});
test('generated admission is closed source DATA, parse only, excludes observer command builders and native imports',()=>{
  const out=build(),bytes=Buffer.from(out.base64,'base64'),text=bytes.toString('utf8');
  assert.equal(bytes.length,out.bytes);assert.equal(createHash('sha256').update(bytes).digest('hex'),out.sha256);
  assert.doesNotMatch(text,/^import |\bimport\s*\(|print-access-token|\.spawn\s*\(/m);
  assert.ok(text.includes("'/home/jvpanettiere/.config/gcloud'"));
  new vm.Script(text.replace(/^export /gm,''));assert.ok(text.includes('executionAuthorized:false'));
});

test('initial cache and observed vendor failures retain fixed assertion-specific stages without contents or values',()=>{
  const fails=(change,stage)=>{const f=fixture();change(f);assert.throws(()=>admit(f.options),error=>error.message==='P6_METADATA_TOOL_ADMISSION_DENIED'&&error.stage===stage);};
  fails(f=>f.options.uid=0,'INPUT');
  for(let i=0;i<2;i++){
    const path=['/home/jvpanettiere/.config','/home/jvpanettiere/.config/gcloud'][i];
    fails(f=>f.rows.delete(path),'CACHE_BEFORE_'+i+'_STAT');
    fails(f=>f.rows.get(path).isDirectory=()=>false,'CACHE_BEFORE_'+i+'_KIND');
    fails(f=>f.rows.get(path).uid=0n,'CACHE_BEFORE_'+i+'_OWNER');
    fails(f=>f.rows.get(path).mode=0o777n,'CACHE_BEFORE_'+i+'_MODE');
    fails(f=>{const real=f.io.realpathSync;f.io.realpathSync=p=>p===path?'/unexpected':real(p);},'CACHE_BEFORE_'+i+'_CANONICAL');
    for(const key of ['ino','dev'])fails(f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{const b=read(p);if(p.endsWith('gcloud.py'))f.rows.get(path)[key]++;return b;};},'CACHE_STABLE_'+i+'_'+key.toUpperCase());
  }
  for(let i=0;i<pins.length;i++)fails(f=>f.hashes.set(f.data.get(pins[i].path),'f'.repeat(64)),i===0?'VENDOR_GCLOUD_PIN':i===1?'VENDOR_PYTHON_PIN':'VENDOR_PIN_'+i);
  fails(f=>f.rows.get('/usr').uid=1000n,'VENDOR_DIRECTORIES');
  fails(f=>{const b=Buffer.from('593.0.0\n');f.data.set(pins[5].path,b);f.hashes.set(b,pins[5].sha256);},'VENDOR_VERSION');
});
