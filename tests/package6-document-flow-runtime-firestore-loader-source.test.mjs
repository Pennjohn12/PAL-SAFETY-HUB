// OFFLINE injected-memory tests. Retained SDK and consumed runner are read as
// TEXT only. Only the hash-pinned guard function is composed into a memory
// module; no runner entry, SDK body, actual require/cache or native client runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {isBuiltin} from 'node:module';
import {createDocumentFirestoreLoader,reviewDocumentFirestoreLoaderGuardSource} from '../tools/package6-document-flow-runtime-firestore-loader-source.mjs';
import {DOCUMENT_FIRESTORE_HOST_SOURCE_PINS} from '../tools/package6-document-flow-runtime-firestore-host-source.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=value=>createHash('sha256').update(value).digest('hex');
const canon=value=>path.win32.resolve(value).toLowerCase();
const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r04/retained-source.json','utf8'));
const packagePath='.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const absolute=name=>path.win32.join(retained.root,packagePath+name);
const runner=fs.readFileSync(path.join(root,'tools/package6-document-provider-r04-check.mjs'));
assert.equal(reviewDocumentFirestoreLoaderGuardSource(runner).reviewedGuardSource,true);
const runnerText=runner.toString('utf8'),start=runnerText.indexOf('const root='),end=runnerText.indexOf('export function providerFailureOutput(');
assert.ok(start>0&&end>start);
// No import of the executable r04 child. The exact reviewed function is reused,
// with only dependency bindings and its source-defined constants around it.
const guardSource="import fs from 'node:fs';\nimport path from 'node:path';\nimport {createHash} from 'node:crypto';\nimport {isBuiltin} from 'node:module';\n"
  +`import {verifyRetainedSourceIdentity} from '${pathToFileURL(path.join(root,'tools/package6-retained-source-identity.mjs'))}';\n`
  +runnerText.slice(start,end);
const {createProviderCoveredLoadGuard}=await import('data:text/javascript;base64,'+Buffer.from(guardSource).toString('base64'));
const raw=new Map(Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).map(name=>[canon(absolute(name)),fs.readFileSync(absolute(name))]));
const negativeParent='.pnpm/debug@4.4.3/node_modules/debug/src/node.js';
raw.set(canon(path.win32.join(retained.root,negativeParent)),fs.readFileSync(path.win32.join(retained.root,negativeParent)));

function memoryLoader(moduleExports={},options={}){
  const alias=new Map(retained.links.map(row=>[canon(path.win32.join(retained.root,row.path)),path.win32.join(retained.root,row.target)]));
  const bytes=new Map([...raw].map(([key,value])=>[key,Buffer.from(value)]));
  const counters={originalLoads:0,constructed:0},builtinValue=Object.freeze({builtin:true});
  const nativeMissing=Object.assign(Error('synthetic optional absence'),{code:'MODULE_NOT_FOUND'});
  let onEvaluate=options.onEvaluate??(()=>{}),returned=options.returned??((value)=>value);
  class ModelModule{constructor(filename){this.id=filename;this.filename=filename;this.exports={};this.loaded=false;}}
  ModelModule._cache=Object.create(null);
  ModelModule._resolveFilename=function(spec){
    if(spec==='supports-color')throw nativeMissing;
    if(!path.win32.isAbsolute(spec))throw Object.assign(Error('unexpected model resolution'),{code:'MODULE_NOT_FOUND'});
    return path.win32.resolve(spec);
  };
  ModelModule._extensions={'.js'(record,filename){
    onEvaluate(filename,record,ModelModule);
    const name=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).find(name=>canon(absolute(name))===canon(filename));
    record.exports=Object.hasOwn(moduleExports,name)?moduleExports[name]:{name};
  },'.json'(record){record.exports={json:true};}};
  ModelModule._load=function(spec,parent,isMain){
    counters.originalLoads++;if(isBuiltin(spec)){options.onBuiltin?.(ModelModule);return builtinValue;}
    const filename=ModelModule._resolveFilename(spec,parent,isMain),existing=ModelModule._cache[filename];
    if(existing)return existing.exports;
    const record=new ModelModule(filename);ModelModule._cache[filename]=record;counters.constructed++;
    try{
      ModelModule._extensions['.js'](record,filename);record.loaded=true;
      return returned(record.exports,record,ModelModule);
    }catch(error){delete ModelModule._cache[filename];throw error;}
  };
  const io=Object.freeze({
    realpathSync(file){const key=canon(file);return alias.get(key)??path.win32.resolve(file);},
    lstatSync(file){const key=canon(file);return {isSymbolicLink:()=>alias.has(key),isFile:()=>bytes.has(key),size:bytes.get(key)?.length};},
    readFileSync(file){const value=bytes.get(canon(file));assert.ok(value,'only retained text in memory');return Buffer.from(value);}
  });
  if(options.before)options.before({ModelModule,bytes,alias,io});
  const guard=createProviderCoveredLoadGuard({moduleApi:ModelModule,retained,io});
  const loader=createDocumentFirestoreLoader({moduleApi:ModelModule,sourceGuard:guard,retained,io,isBuiltin});
  const originals=[Object.getOwnPropertyDescriptor(ModelModule,'_load'),Object.getOwnPropertyDescriptor(ModelModule,'_resolveFilename'),
    Object.getOwnPropertyDescriptor(ModelModule._extensions,'.js'),Object.getOwnPropertyDescriptor(ModelModule._extensions,'.json')];
  if(options.activate!==false)loader.install();
  return {loader,guard,ModelModule,bytes,alias,io,counters,nativeMissing,builtinValue,originals,
    setEvaluate(fn){onEvaluate=fn;},setReturn(fn){returned=fn;}};
}

// Reuse only the existing host model construction, not its 12 tests. Replace
// its direct prepare call with this loader's collect + same-host preparation.
const parent=path.join(root,'tests/package6-document-flow-runtime-firestore-host-source.test.mjs');
const parentText=fs.readFileSync(parent,'utf8');assert.equal(hash(parentText),'5a960a1a2d50a97edf1747ea05e5029125b06393691b437a3e007b4fb4fec736');
const cutoff=parentText.indexOf("test('retained export");assert.ok(cutoff>0);
const prefix=parentText.slice(0,cutoff).replace(',import.meta.url)',','+JSON.stringify(pathToFileURL(parent).href)+')');
const {source:hostModel,journey}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {source,journey};').toString('base64'));
function once(source,from,to){assert.equal(source.split(from).length,2);return source.replace(from,()=>to);}
let composed=once(hostModel,'moduleChange=()=>{},txChange=()=>{}','moduleChange=()=>{},txChange=()=>{},hostFor');
composed=once(composed,'prepareDocumentFlowFirestoreHost({db,modules,qualificationMaxAttempts:1})','hostFor({db,modules})');
const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(composed).toString('base64'));

test('guard source composition is pinned text and does not import the consumed runner',()=>{
  assert.equal(reviewDocumentFirestoreLoaderGuardSource(runner).nativeQualified,false);
  assert.throws(()=>reviewDocumentFirestoreLoaderGuardSource(Buffer.from(runnerText+'\n')));
});

test('observed retained module/cache assembly feeds the same host and complete current app model',async()=>{
  let captured;
  const x=await fixture({hostFor({db,modules}){
    captured=memoryLoader(modules,{onEvaluate(filename,record,M){
      if(canon(filename)===canon(absolute('index.js')))for(const name of Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).filter(n=>n!=='index.js'))M._load(absolute(name),record,false);
    }});
    const loaded=captured.loader.collect();
    for(const name of Object.keys(modules))assert.equal(loaded[name],modules[name]);
    return captured.loader.prepareHost({db,qualificationMaxAttempts:1});
  }});
  const pending=await journey(x);await x.ledger.validate();
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+pending.approvalId).state,'consumed');
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.ledger.diagnostic().trackedPaths,13);assert.equal(x.ledger.diagnostic().auditPaths,8);
  assert.equal(captured.loader.diagnostic().requiredExports,15);assert.equal(captured.loader.diagnostic().observedModules,15);
  assert.equal(captured.counters.constructed,15);assert.equal(captured.loader.assertCurrent(),true);
  x.close();captured.loader.close();const d=captured.loader.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.unsafe,false);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','cacheModified'])assert.equal(d[key],false);
  assert.equal(d.restoredHookCount,4);
  assert.deepEqual(Object.getOwnPropertyDescriptor(captured.ModelModule,'_load'),captured.originals[0]);
  assert.equal(Object.keys(captured.ModelModule._cache).length,15,'observer does not evict evidence');
});

test('cold retained cache and unchanged original callbacks are required before any loaded exports',()=>{
  assert.throws(()=>memoryLoader({}, {before({ModelModule}){const record=new ModelModule(absolute('index.js'));record.loaded=true;ModelModule._cache[record.filename]=record;}}));
  const x=memoryLoader({}, {activate:false});x.ModelModule._resolveFilename=()=>absolute('index.js');
  assert.throws(()=>x.loader.install());assert.equal(x.counters.originalLoads,0);
});

test('host descriptor mismatch remains terminal even when all four owned loader hooks restore',async()=>{
  let captured;
  await assert.rejects(fixture({moduleChange(modules){
    Object.defineProperty(modules['index.js'],'CollectionReference',{configurable:false});
  },hostFor({db,modules}){
    captured=memoryLoader(modules);captured.loader.collect();
    return captured.loader.prepareHost({db,qualificationMaxAttempts:1});
  }}),/P6_DOCUMENT_FIRESTORE_HOST_DENIED/);
  assert.equal(captured.loader.diagnostic().primary,'HOST_PREPARATION');
  assert.throws(()=>captured.loader.assertCurrent());assert.throws(()=>captured.loader.close());
  const d=captured.loader.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.unsafe,true);
  assert.equal(d.ownedHookCount,4);assert.equal(d.restoredHookCount,4);assert.equal(d.cleanupReady,false);
  assert.deepEqual(d.closure,['LOADER_POSTFLIGHT']);
  for(const [i,[owner,key]]of [[captured.ModelModule,'_load'],[captured.ModelModule,'_resolveFilename'],
    [captured.ModelModule._extensions,'.js'],[captured.ModelModule._extensions,'.json']].entries()){
    assert.deepEqual(Object.getOwnPropertyDescriptor(owner,key),captured.originals[i]);
  }
});

test('returned foreign exports, injected records and replaced original cache records fail without publication',()=>{
  for(const mode of ['return','insert','replace']){
    const x=memoryLoader({}, {returned(value,record,M){
      if(mode==='return')return {};
      if(mode==='insert'){const f=absolute('types.js');M._cache[f]=new M(f);M._cache[f].loaded=true;}
      if(mode==='replace'){const f=record.filename;M._cache[f]=new M(f);M._cache[f].exports=value;M._cache[f].loaded=true;}
      return value;
    }});
    assert.throws(()=>x.loader.collect());
  }
});

test('source guard rejects changed bytes and aliases before any host is prepared',()=>{
  const x=memoryLoader();x.bytes.set(canon(absolute('index.js')),Buffer.from('changed source'));
  assert.throws(()=>x.loader.collect());assert.equal(x.counters.originalLoads,0);assert.equal(x.guard.denied(),1);
  const y=memoryLoader();const [key]=y.alias.keys();y.alias.set(key,'C:\\foreign');
  assert.throws(()=>y.loader.collect());assert.equal(y.counters.originalLoads,0);
});

test('published exports, cache records and module-cache substitution are detected without rewriting evidence',()=>{
  for(const change of [x=>{x.ModelModule._cache[absolute('types.js')].exports={};},
    x=>{x.ModelModule._cache[absolute('types.js')]=new x.ModelModule(absolute('types.js'));},
    x=>{x.ModelModule._cache=Object.create(null);},
    x=>{x.ModelModule._cache[absolute('types.js')].exports.extra=true;}]){
    const x=memoryLoader();x.loader.collect();change(x);assert.throws(()=>x.loader.assertCurrent());assert.equal(x.loader.diagnostic().unsafe,true);
  }
});

test('observed circular partial exports and the guard approved native absence retain original behavior',()=>{
  let originalAbsence;
  const x=memoryLoader({}, {onEvaluate(filename,record,M){
    if(canon(filename)===canon(absolute('index.js')))M._load(absolute('transaction.js'),record,false);
    if(canon(filename)===canon(absolute('transaction.js'))){
      assert.equal(M._load(absolute('index.js'),record,false),M._cache[absolute('index.js')].exports);
      M._load(path.win32.join(retained.root,negativeParent),record,false);
    }
    if(canon(filename)===canon(path.win32.join(retained.root,negativeParent)))try{M._load('supports-color',record,false);}catch(error){originalAbsence=error;}
  }});
  x.loader.collect();assert.equal(originalAbsence,x.nativeMissing);assert.equal(x.loader.diagnostic().permittedAbsences,1);
  assert.equal(x.guard.negativeCounts().supportsColor,1);assert.equal(x.loader.diagnostic().unsafe,false);
  assert.equal(x.ModelModule._load('node:fs',null,false),x.builtinValue);x.loader.close();
});

test('load failures preserve the original error and closure cannot be mistaken for process shutdown',()=>{
  const original=Error('synthetic module failure');const x=memoryLoader({}, {onEvaluate(){throw original;}});
  assert.throws(()=>x.loader.collect(),error=>error===original);assert.equal(x.loader.diagnostic().primary,'EVALUATION_FAILED');
  assert.throws(()=>x.loader.close());assert.deepEqual(x.loader.diagnostic().closure,['LOADER_POSTFLIGHT']);
  assert.equal(x.loader.diagnostic().cleanupReady,false);
  const y=memoryLoader();y.setEvaluate(()=>{assert.throws(()=>y.loader.close());});assert.throws(()=>y.loader.collect());
  assert.equal(y.loader.diagnostic().primary,'CLOSE_PENDING');
});

test('foreign hook replacement is retained and owned descriptors restore separately from primary failure',()=>{
  for(const key of ['_load','_resolveFilename','.js','.json']){
    const x=memoryLoader();x.loader.collect();const owner=key.startsWith('.')?x.ModelModule._extensions:x.ModelModule;
    const foreign=()=>{};Object.defineProperty(owner,key,{value:foreign,writable:true,configurable:true});
    assert.throws(()=>x.loader.assertCurrent());assert.throws(()=>x.loader.close());assert.equal(owner[key],foreign);
    assert.equal(x.loader.diagnostic().restoredHookCount,3);assert.ok(x.loader.diagnostic().closure.some(c=>c.startsWith('RESTORE_CONFLICT_')));
  }
});

test('unassociated duplicate wrong-record and premature-completion extension calls cannot publish exports',()=>{
  const direct=memoryLoader(),filename=absolute('index.js'),record=new direct.ModelModule(filename);
  assert.throws(()=>direct.ModelModule._extensions['.js'](record,filename));assert.equal(direct.counters.originalLoads,0);
  for(const mode of ['duplicate','wrong','premature','replace-before-return']){
    const x=memoryLoader({}, {onEvaluate(filename,record,M){
      if(mode==='duplicate')M._extensions['.js'](record,filename);
      if(mode==='wrong')M._extensions['.json'](new M(filename),filename);
      if(mode==='premature')record.loaded=true;
      if(mode==='replace-before-return')M._cache[filename]=new M(filename);
    }});
    assert.throws(()=>x.loader.collect());assert.equal(x.loader.diagnostic().requiredExports,0);assert.equal(x.loader.diagnostic().unsafe,true);
  }
});

test('nested guarded load is bounded and incomplete entries never acquire host provenance',()=>{
  const x=memoryLoader({}, {onEvaluate(filename,record,M){
    function recurse(n){if(n) return M._load('node:fs',record,false);}
    // A builtin does not create a cache allocation or qualify a host export.
    assert.ok(recurse(1).builtin);
    M._cache[filename].loaded=false;
  }});
  x.loader.collect();assert.equal(x.loader.diagnostic().observedAllocations,15);x.loader.close();
  // Direct original-loader bypass creates a cache record with no observation.
  const y=memoryLoader({}, {activate:false});y.ModelModule._load(absolute('index.js'),null,false);
  assert.throws(()=>y.loader.install());assert.equal(y.loader.diagnostic().requiredExports,0);
  const z=memoryLoader({}, {onBuiltin(M){M._load('node:fs',null,false);}});
  assert.throws(()=>z.ModelModule._load('node:fs',null,false));assert.equal(z.loader.diagnostic().primary,'LOAD_BOUND');
  assert.equal(z.counters.originalLoads,64);
  const forged=memoryLoader();assert.throws(()=>forged.ModelModule._load('supports-color',{filename:path.win32.join(retained.root,negativeParent)},false));
  assert.equal(forged.guard.approvedAbsences(),0);assert.equal(forged.counters.originalLoads,0);
});
