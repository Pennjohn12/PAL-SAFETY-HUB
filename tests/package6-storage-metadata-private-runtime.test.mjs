import test from 'node:test';
import assert from 'node:assert/strict';
import {stageP6PrivateMetadataRuntime,P6_PRIVATE_METADATA_RUNTIME as P} from '../tools/package6-storage-metadata-private-runtime.mjs';
// No binary allocation, real fs, process, timer or SDK. Trusted fake IO carries
// an opaque byte token; a native binding and actual durability remain untested.
function fixture(){
  const calls=[],files=new Map(),descriptors=new Map();let next=7;
  const token={byteLength:P.bytes};
  const stat=(kind,uid,mode,ino,size=0)=>({uid,mode,ino,dev:1,size,mtimeNs:3,ctimeNs:4,
    isFile:()=>kind==='file',isDirectory:()=>kind==='dir',isSymbolicLink:()=>false});
  files.set('/home',stat('dir',0,0o755,1));files.set('/home/jvpanettiere',stat('dir',1000,0o700,2));
  files.set(P.source,stat('file',0,0o777,3,P.bytes));
  const get=path=>{if(!files.has(path))throw Object.assign(Error('PRIVATE'),{code:'ENOENT'});return files.get(path);};
  const convert=(s,options)=>options?.bigint?Object.fromEntries(Object.entries(s).map(([k,v])=>[k,typeof v==='number'?BigInt(v):v])):{...s};
  const io={
    realpathSync:p=>p,lstatSync:(p,o)=>convert(get(p),o),
    readFileSync:p=>{calls.push(['read',p]);get(p);return token;},
    mkdirSync(p,o){calls.push(['mkdir',p,o]);assert.equal(files.has(p),false);files.set(p,stat('dir',1000,o.mode,4));},
    openSync(p,flags,mode){calls.push(['open',p,flags,mode]);if(flags==='wx'){assert.equal(files.has(p),false);files.set(p,stat('file',1000,mode,5));}else get(p);const fd=next++;descriptors.set(fd,p);return fd;},
    fstatSync:(fd,o)=>convert(get(descriptors.get(fd)),o),
    writeSync(fd,value,offset,length){calls.push(['write',fd]);assert.equal(value,token);assert.equal(offset,0);assert.equal(length,P.bytes);get(descriptors.get(fd)).size=length;return length;},
    fsyncSync:fd=>{calls.push(['sync',fd]);assert.ok(descriptors.has(fd));},
    closeSync:fd=>{calls.push(['close',fd]);assert.ok(descriptors.delete(fd));}
  };
  return {calls,files,descriptors,io,options:{runtime:{platform:'linux',version:'v26.13.0',uid:1000},io,hash:()=>P.sha256}};
}
test('copy contract preserves unsafe observed source, exclusively creates exact private copy, never adopts or launches',()=>{
  const f=fixture(),original={...f.files.get(P.source)},r=stageP6PrivateMetadataRuntime(f.options);
  assert.deepEqual(r,{status:'COPY_VERIFIED_ONLY',primary:null,closure:null,ownedRoot:true,executionReady:false,runtimeAdopted:false});
  assert.deepEqual(f.files.get(P.source),original);assert.equal(f.files.get(P.target).mode,0o500);
  assert.equal(f.files.get(P.root).mode,0o700);assert.equal(f.descriptors.size,0);
  assert.deepEqual(f.calls.filter(x=>x[0]==='write').length,1);
  assert.deepEqual(f.calls.filter(x=>x[0]==='sync').length,3);
  assert.deepEqual(f.calls.filter(x=>x[0]==='read').map(x=>x[1]),[P.source,P.target,P.source]);
});
test('existing root, wrong host, unsafe parent, symlink and wrong source content stop without creation',()=>{
  for(const change of [
    f=>f.files.set(P.root,f.files.get('/home/jvpanettiere')),
    f=>f.options.runtime.uid=0,f=>f.options.runtime.version='v22.23.2',
    f=>f.files.get('/home').mode=0o777,f=>f.files.get(P.source).isSymbolicLink=()=>true,
    f=>f.files.get(P.source).size--,f=>f.options.hash=()=> '0'.repeat(64),
    f=>f.io.realpathSync=p=>p===P.source?'/other':p
  ]){const f=fixture();change(f);assert.equal(stageP6PrivateMetadataRuntime(f.options).status,'FAILED');assert.equal(f.calls.some(x=>x[0]==='mkdir'),false);}
});
test('partial write, sync or close faults preserve separate errors and partial owned files without retry',()=>{
  for(const failure of ['write','sync','close','both']){
    const f=fixture();if(['write','both'].includes(failure))f.io.writeSync=()=>{throw Error('PRIVATE WRITE');};
    if(failure==='sync')f.io.fsyncSync=()=>{throw Error('PRIVATE SYNC');};
    if(['close','both'].includes(failure))f.io.closeSync=()=>{throw Error('PRIVATE CLOSE');};
    const r=stageP6PrivateMetadataRuntime(f.options);assert.equal(r.status,'FAILED');assert.equal(r.ownedRoot,true);
    assert.equal(r.primary,['write','both'].includes(failure)?'FILE_WRITE':failure==='sync'?'FILE_SYNC':'FILE_CLOSE');
    assert.equal(r.closure,['close','both'].includes(failure)?'FILE_CLOSE':null);
    assert.equal(f.files.has(P.target),true);assert.equal(f.calls.filter(x=>x[0]==='open'&&x[2]==='wx').length,1);
    assert.doesNotMatch(JSON.stringify(r),/PRIVATE/);
  }
});
test('readback mode, owner, contents, inode, source or directory changes cannot confirm a copy',()=>{
  for(const reason of ['mode','special-mode','owner','contents','inode','source','root']){
    const f=fixture(),close=f.io.closeSync;let changed=false;
    if(reason==='contents')f.options.hash=()=>f.calls.filter(x=>x[0]==='read').length===2?'bad':P.sha256;
    f.io.closeSync=fd=>{close(fd);if(!changed){changed=true;const t=f.files.get(P.target);
      if(reason==='mode')t.mode=0o555;if(reason==='special-mode')t.mode=0o4500;if(reason==='owner')t.uid=2000;if(reason==='inode')t.ino++;
      if(reason==='source')f.files.get(P.source).ctimeNs++;
      if(reason==='root')f.files.get(P.root).ino++;
    }};
    const r=stageP6PrivateMetadataRuntime(f.options);assert.equal(r.status,'FAILED',reason);
    assert.equal(r.executionReady,false);assert.equal(f.files.has(P.target),true);
  }
});
test('source snapshot races and invalid descriptor refuse with no unowned close',()=>{
  const race=fixture(),read=race.io.readFileSync;race.io.readFileSync=p=>{const b=read(p);race.files.get(P.source).mtimeNs++;return b;};
  assert.equal(stageP6PrivateMetadataRuntime(race.options).primary,'SOURCE');assert.equal(race.calls.some(x=>x[0]==='mkdir'),false);
  const f=fixture();f.io.openSync=()=>-1;
  assert.equal(stageP6PrivateMetadataRuntime(f.options).primary,'FILE_CREATE');assert.equal(f.calls.some(x=>x[0]==='close'),false);
});
test('exact getter-free inputs refuse unknown properties and accessors before IO',()=>{
  const f=fixture();f.options.extra=true;assert.equal(stageP6PrivateMetadataRuntime(f.options).primary,'INPUT');assert.equal(f.calls.length,0);
  let called=false;delete f.options.extra;Object.defineProperty(f.options,'io',{get(){called=true;throw 0;}});
  assert.equal(stageP6PrivateMetadataRuntime(f.options).primary,'INPUT');assert.equal(called,false);
});
test('short writes and directory identity/sync/close faults preserve owned state without confirmation',()=>{
  for(const kind of ['short','directory-identity','directory-sync','directory-close']){
    const f=fixture(),sync=f.io.fsyncSync,close=f.io.closeSync,fstat=f.io.fstatSync;
    if(kind==='short')f.io.writeSync=()=>P.bytes-1;
    if(kind==='directory-identity')f.io.fstatSync=(fd,o)=>{const s=fstat(fd,o);if(f.descriptors.get(fd)===P.root)s.ino++;return s;};
    if(kind==='directory-sync')f.io.fsyncSync=fd=>{if(f.descriptors.get(fd)===P.root)throw Error('PRIVATE');sync(fd);};
    if(kind==='directory-close')f.io.closeSync=fd=>{if(f.descriptors.get(fd)===P.root)throw Error('PRIVATE');close(fd);};
    const r=stageP6PrivateMetadataRuntime(f.options);
    assert.equal(r.status,'FAILED');assert.equal(r.ownedRoot,true);assert.equal(f.files.has(P.target),true);
    assert.equal(r.primary,kind==='short'?'FILE_WRITE':kind==='directory-close'?'DIRECTORY_CLOSE':'DIRECTORY_SYNC');
    assert.equal(r.closure,kind==='directory-close'?'FILE_CLOSE':null);
  }
});
test('parent entry sync requires original parent identity and preserves primary versus close faults',()=>{
  for(const fault of ['identity','sync','close','both']){
    const f=fixture(),fsync=f.io.fsyncSync,close=f.io.closeSync,fstat=f.io.fstatSync;
    f.io.fstatSync=(fd,o)=>{const s=fstat(fd,o);if(fault==='identity'&&f.descriptors.get(fd)==='/home/jvpanettiere')s.ino++;return s;};
    f.io.fsyncSync=fd=>{if(['sync','both'].includes(fault)&&f.descriptors.get(fd)==='/home/jvpanettiere')throw Error('PRIVATE');fsync(fd);};
    f.io.closeSync=fd=>{if(['close','both'].includes(fault)&&f.descriptors.get(fd)==='/home/jvpanettiere')throw Error('PRIVATE');close(fd);};
    const r=stageP6PrivateMetadataRuntime(f.options);assert.equal(r.status,'FAILED');
    assert.equal(r.primary,fault==='close'?'PARENT_CLOSE':'PARENT_SYNC');
    assert.equal(r.closure,['close','both'].includes(fault)?'FILE_CLOSE':null);
    assert.equal(f.files.has(P.target),true);assert.equal(r.executionReady,false);
  }
});
