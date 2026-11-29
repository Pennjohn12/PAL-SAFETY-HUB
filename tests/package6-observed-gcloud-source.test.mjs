import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {captureP6ObservedGcloudEntry,buildP6ObservedGcloudSourceCapture,P6_OBSERVED_GCLOUD_ENTRY as P} from '../tools/package6-observed-gcloud-source.mjs';
function fixture(){
  const rows=new Map(),reads=[];
  const stat=kind=>({uid:0n,mode:0o755n,size:kind==='file'?BigInt(P.bytes):1n,ino:1n,dev:1n,mtimeNs:2n,ctimeNs:3n,isFile:()=>kind==='file',isDirectory:()=>kind==='dir',isSymbolicLink:()=>false});
  for(const p of ['/usr','/usr/lib','/usr/lib/google-cloud-sdk','/usr/lib/google-cloud-sdk/bin'])rows.set(p,stat('dir'));rows.set(P.path,stat('file'));
  const value={byteLength:P.bytes,toString:encoding=>{assert.equal(encoding,'base64');return 'SYNTHETIC_SOURCE';}};
  const io={lstatSync:p=>{if(!rows.has(p))throw 0;return {...rows.get(p)};},realpathSync:p=>p,readFileSync:p=>{reads.push(p);return value;}};
  return {rows,reads,io,options:{io,hash:()=>P.sha256}};
}
test('newly fingerprinted exact entry source only; no interpreter execution or qualification',()=>{
  const f=fixture(),r=captureP6ObservedGcloudEntry(f.options);assert.equal(r.status,'PINNED_ENTRY_SOURCE_ONLY');assert.equal(r.sourceBase64,'SYNTHETIC_SOURCE');assert.equal(r.executed,false);assert.equal(r.toolchainQualified,false);assert.deepEqual(f.reads,[P.path]);
});
test('source not disclosed on hash/size/mode/owner/link or snapshot/directory identity drift',()=>{
  for(const change of [f=>f.options.hash=()=> 'bad',f=>f.rows.get(P.path).size++,f=>f.rows.get(P.path).mode=0o777n,f=>f.rows.get(P.path).uid=1000n,
    f=>f.rows.get(P.path).isSymbolicLink=()=>true,f=>f.io.realpathSync=p=>p===P.path?'/other':p,
    f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{f.rows.get(p).ctimeNs++;return read(p);};},
    f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{f.rows.get('/usr/lib').ino++;return read(p);};}]){
    const f=fixture();change(f);const r=captureP6ObservedGcloudEntry(f.options);assert.equal(r.status,'DENIED');assert.equal(Object.hasOwn(r,'sourceBase64'),false);
  }
});
test('capture source parses/quotes only; no process/script/credential/request or write operation',()=>{
  const b=buildP6ObservedGcloudSourceCapture();new vm.Script(b.javascript);
  const quoted=b.command.slice(b.command.indexOf(" -e '")+5,-6);assert.equal(quoted.replaceAll("'\\''","'"),b.javascript);assert.equal(b.executionReady,false);
  assert.doesNotMatch(b.javascript,/\.(?:spawn\w*|exec\w*|write\w*|chmod\w*|mkdir\w*|fetch)\s*\(/);assert.doesNotMatch(b.javascript,/\.config\/gcloud|print-access-token|\/usr\/bin\/python/);
});
