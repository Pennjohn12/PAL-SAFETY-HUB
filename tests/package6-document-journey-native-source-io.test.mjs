// Builtin-only models; no SDK imports, process/backend, native host or file writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createDocumentJourneyNativeSourceIo} from '../tools/package6-document-journey-native-source-io.mjs';
import {buildDocumentJourneySourceIoHostSource} from '../tools/package6-document-journey-source-io-host-source.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
function fixture(){
  const log=[],bytes=Buffer.from('synthetic source'),result={file:true};let hook=()=>{};
  function ordinary(){throw Error('ordinary resolver must not run');}
  ordinary.native=function(...args){log.push(['realpathSync',this,args]);hook();return 'C:\\synthetic\\resolved';};
  const nativeFs={readFileSync(...args){log.push(['readFileSync',this,args]);hook();return bytes;},
    lstatSync(...args){log.push(['lstatSync',this,args]);hook();return result;},realpathSync:ordinary};
  const adapter=createDocumentJourneyNativeSourceIo({nativeFs});
  return {nativeFs,adapter,log,bytes,result,hook(fn){hook=fn;}};
}
test('ports perform exactly one original read/stat/native resolution and preserve arguments/results',()=>{
  const f=fixture();assert.equal(f.log.length,0);
  assert.equal(f.adapter.io.readFileSync('synthetic',null),f.bytes);
  assert.equal(f.adapter.io.lstatSync('synthetic'),f.result);
  assert.equal(f.adapter.io.realpathSync('synthetic'),'C:\\synthetic\\resolved');
  assert.deepEqual(f.log.map(x=>[x[0],x[2]]),[['readFileSync',['synthetic',null]],['lstatSync',['synthetic']],['realpathSync',['synthetic']]]);
  assert.equal(f.log[0][1],f.nativeFs);assert.equal(f.log[2][1],f.nativeFs.realpathSync);
  assert.equal(Object.isFrozen(f.adapter.io),true);assert.equal(f.adapter.diagnostic().cachedObservations,0);
});
test('native callback accessors/proxies and missing native method are rejected without invocation',()=>{
  for(const kind of ['getter','missing','proxy']){
    const f=fixture();let invoked=0;
    if(kind==='getter')Object.defineProperty(f.nativeFs.realpathSync,'native',{get(){invoked++;throw Error('getter');}});
    if(kind==='missing')delete f.nativeFs.realpathSync.native;
    if(kind==='proxy')f.nativeFs.realpathSync.native=new Proxy(()=>{invoked++;},{});
    assert.throws(()=>createDocumentJourneyNativeSourceIo({nativeFs:f.nativeFs}),/SOURCE_IO_DENIED/);assert.equal(invoked,0);
  }
});
test('each captured port and descriptor is checked before dispatch; restoring it cannot clear poison',()=>{
  for(const key of ['readFileSync','lstatSync','realpathSync','native','descriptor','prototype']){
    const f=fixture(),parent=key==='native'?f.nativeFs.realpathSync:f.nativeFs;
    const property=key==='descriptor'?'lstatSync':key,old=Object.getOwnPropertyDescriptor(parent,property),proto=Object.getPrototypeOf(f.nativeFs);
    if(key==='prototype')Object.setPrototypeOf(f.nativeFs,null);
    else if(key==='descriptor')Object.defineProperty(parent,property,{...old,enumerable:!old.enumerable});
    else parent[property]=()=>{};
    assert.throws(()=>f.adapter.io.readFileSync('synthetic'),/SOURCE_IO_DENIED/);assert.equal(f.log.length,0);
    if(key==='prototype')Object.setPrototypeOf(f.nativeFs,proto);else Object.defineProperty(parent,property,old);
    assert.throws(()=>f.adapter.io.readFileSync('synthetic'),/SOURCE_IO_DENIED/);assert.equal(f.log.length,0);
  }
});
test('drift or reentry inside a callback cannot publish its return',()=>{
  for(const mode of ['drift','reentry']){
    const f=fixture();f.hook(()=>{
      if(mode==='drift')f.nativeFs.realpathSync.native=()=>{};
      else {try{f.adapter.io.lstatSync('nested');}catch{}}
    });
    assert.throws(()=>f.adapter.io.readFileSync('synthetic'),/SOURCE_IO_DENIED/);
    assert.equal(f.log.length,1);assert.equal(f.adapter.diagnostic().unsafe,true);assert.equal(f.adapter.diagnostic().busy,false);
  }
});
test('original error is preserved with no alternate method or retry',()=>{
  const f=fixture(),failure=Object.assign(Error('synthetic failure'),{code:'ENOENT'});
  f.hook(()=>{throw failure;});assert.throws(()=>f.adapter.io.realpathSync('synthetic'),error=>error===failure);
  assert.throws(()=>f.adapter.io.realpathSync('synthetic'),/SOURCE_IO_DENIED/);assert.equal(f.log.length,1);
});
test('next call after an await performs a fresh native observation',async()=>{
  const f=fixture();f.adapter.io.realpathSync('same');await Promise.resolve();f.adapter.io.realpathSync('same');
  assert.equal(f.log.length,2);assert.equal(f.adapter.diagnostic().cachedObservations,0);
  await Promise.resolve();f.nativeFs.realpathSync.native=()=>{};
  assert.throws(()=>f.adapter.io.realpathSync('same'),/SOURCE_IO_DENIED/);assert.equal(f.log.length,2);
});

// Reuse the exact CURRENT source guard as text; no consumed runner or SDK graph
// is imported. The native load and filesystem are only injected memory functions.
const guardBytes=fs.readFileSync(new URL('../tools/package6-document-firestore-host-r04-check.mjs',import.meta.url));
assert.equal(hash(guardBytes),'58822d8154d734d07501b2bf48d2a0cf424b2f9f44cd54b29e8716a67ca8c0ea');
const guardText=guardBytes.toString('utf8'),guardStart=guardText.indexOf('export function createProviderCoveredLoadGuard('),guardEnd=guardText.indexOf('export function providerFailureOutput(');
assert.ok(guardStart>=0&&guardEnd>guardStart);
const createGuard=new Function('path','fs','isBuiltin','sha','NEGATIVE_LOOKUPS',guardText.slice(guardStart,guardEnd).replace('export ','')+';return createProviderCoveredLoadGuard;')(path,null,()=>false,hash,[]);
function guarded(){
  const root='C:/synthetic/source',alias=path.resolve(root,'alias'),target=path.resolve(root,'file.js');
  let body=Buffer.from('synthetic source'),linkTarget=target,isLink=true,loads=0,hashes=0;
  const initial=Buffer.from(body),counts={reads:0,stats:0,paths:0};
  const ordinary=()=>{throw Error('legacy path lookup');};ordinary.native=file=>{counts.paths++;return file===alias?linkTarget:file;};
  const nativeFs={realpathSync:ordinary,lstatSync(file){counts.stats++;return {isSymbolicLink:()=>file===alias&&isLink,isFile:()=>file===target,size:body.length};},readFileSync(){counts.reads++;return Buffer.from(body);}};
  const retained={root,files:[{path:'file.js',bytes:initial.length,sha256:hash(initial)}],links:[{path:'alias',target:'file.js'}]};
  const adapter=createDocumentJourneyNativeSourceIo({nativeFs});
  const moduleApi={_resolveFilename:()=>target,_load:()=>{loads++;return Object.freeze({synthetic:true});}};
  const guard=createGuard({moduleApi,retained,io:adapter.io,builtin:()=>false,hash:value=>{hashes++;return hash(value);},platform:'win32'});
  guard.load.call(moduleApi,'synthetic',null,false);
  return {guard,counts,loads:()=>loads,hashes:()=>hashes,changeBody(){body=Buffer.from('changed!! source');},changeAlias(){linkTarget='C:/foreign';},removeAlias(){isLink=false;}};
}
test('unchanged exact guard still rehashes content and resolves aliases on every postflight',()=>{
  const f=guarded(),before={...f.counts},hashes=f.hashes();f.guard.postflight();f.guard.postflight();
  assert.equal(f.counts.reads-before.reads,2);assert.equal(f.hashes()-hashes,2);
  assert.equal(f.counts.paths-before.paths,2);assert.equal(f.counts.stats-before.stats,4);assert.equal(f.loads(),1);
});
test('same guard rejects content and alias drift after awaits without another native load',async()=>{
  for(const change of ['changeBody','changeAlias','removeAlias']){
    const f=guarded();f.guard.postflight();await Promise.resolve();f[change]();
    assert.throws(()=>f.guard.postflight(),/LOAD_GUARD_DENIED/);assert.equal(f.loads(),1);
  }
});
test('host adaptation changes only the IO port and import; consumed host/guard remain pinned',()=>{
  const original=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r03.mjs',import.meta.url)),built=buildDocumentJourneySourceIoHostSource();
  const newline=original.includes(Buffer.from('\r\n'))?'\r\n':'\n';
  const restored=built.source.replace("import {createDocumentJourneyNativeSourceIo} from './package6-document-journey-native-source-io.mjs';"+newline,'')
    .replace('native:createDocumentJourneyNativeSourceIo({nativeFs:fs}).io,nowNs:','native:fs,nowNs:');
  assert.equal(restored===original.toString('utf8'),true,'two inverse substitutions restore the exact input bytes');assert.throws(()=>buildDocumentJourneySourceIoHostSource(()=>Buffer.concat([original,Buffer.from('\n')])));
  assert.equal(built.manifest.changes,2);assert.equal(built.manifest.checkCadenceChanged,false);assert.equal(built.manifest.executionReady,false);
});

test('new Windows path port agrees on the complete pinned retained source matrix, read-only',()=>{
  assert.equal(process.version,'v22.23.2');
  const raw=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json');
  assert.equal(raw.length,657554);assert.equal(hash(raw),'627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee');
  const retained=JSON.parse(raw),rows=[...retained.links,...retained.files];
  assert.equal(retained.root,'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules');
  assert.ok(rows.length>0&&rows.length<=6000);
  const io=createDocumentJourneyNativeSourceIo({nativeFs:fs}),canon=value=>path.win32.resolve(value).toLowerCase();
  const origin=process.hrtime.bigint();let ordinaryNs=0n,nativeNs=0n;
  for(const [index,row]of rows.entries()){
    assert.ok(process.hrtime.bigint()-origin<20000000000n,'bounded read-only path review');
    const file=path.resolve(retained.root,row.path);assert.ok(canon(file).startsWith(canon(retained.root)+'\\'));
    let ordinary,native;
    // Alternate first caller so timing is not uniformly biased by warm paths.
    for(const mode of index%2?['native','ordinary']:['ordinary','native']){
      const start=process.hrtime.bigint();
      if(mode==='native'){native=io.io.realpathSync(file);nativeNs+=process.hrtime.bigint()-start;}
      else {ordinary=fs.realpathSync(file);ordinaryNs+=process.hrtime.bigint()-start;}
    }
    assert.equal(canon(native),canon(ordinary));
  }
  assert.deepEqual(io.diagnostic().calls,{readFileSync:0,lstatSync:0,realpathSync:rows.length});
  console.log('READ_ONLY_SOURCE_PATH_MATRIX '+JSON.stringify({aliases:retained.links.length,files:retained.files.length,
    matched:rows.length,ordinaryMs:Number(ordinaryNs)/1e6,nativePortMs:Number(nativeNs)/1e6,
    cachedObservations:0,sdkEvaluated:false,filesystemWrites:0,nativeWorkflowQualified:false}));
});
