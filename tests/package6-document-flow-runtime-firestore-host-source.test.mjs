// New/affected OFFLINE assembly checks only. Actual app/hook/journal/ledger code;
// native-shaped classes are models. No retained SDK graph is evaluated.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const sha=v=>createHash('sha256').update(v).digest('hex');
let hostSource=fs.readFileSync(new URL('../tools/package6-document-flow-runtime-firestore-host-source.mjs',import.meta.url),'utf8');
hostSource=hostSource.replace(/from '\.\/(package6-[^']+)'/g,(_,name)=>`from '${pathToFileURL(path.join(root,'tools',name))}'`);
const hostUrl='data:text/javascript;base64,'+Buffer.from(hostSource).toString('base64');
const host=await import(hostUrl);
const parent=path.join(root,'tests/package6-document-flow-runtime-firestore-factory-source.test.mjs'),text=fs.readFileSync(parent,'utf8');
assert.equal(sha(text),'ead1f07585fc7032c855fb0a6266833ec3ce41273c2c0b9573c28fe108336413');
const cutoff=text.indexOf('const {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cutoff>0);
// Reuse the accepted model's construction without importing/rerunning its tests.
const prefix=text.slice(0,cutoff).replaceAll('import.meta.url',JSON.stringify(pathToFileURL(parent).href));
const prepared=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {source};').toString('base64'));
function once(s,a,b){assert.equal(s.split(a).length,2,'unique adaptation: '+a.slice(0,70));return s.replace(a,()=>b);}
function section(s,a,b,next){assert.equal(s.split(a).length,2);assert.equal(s.split(b).length,2);const start=s.indexOf(a),end=s.indexOf(b,start);assert.ok(end>start);return s.slice(0,start)+next+s.slice(end);}
let source=prepared.source;
source=`import {prepareDocumentFlowFirestoreHost} from '${hostUrl}';\n`+source;
source=once(source,'factoryDiagnostic=()=>{},queryReference=()=>{}','factoryDiagnostic=()=>{},queryReference=()=>{},moduleChange=()=>{},txChange=()=>{}');
source=once(source,'const values=createDocumentTransactionValueContract({Timestamp,serverTimestamp:SERVER,deleteSentinel:DELETE});','let values;');
source=once(source,'  class Tx{',`  class Serializer{constructor(firestore){this.firestore=firestore;}}
  class WriteBatch{constructor(firestore){this._firestore=firestore;this._serializer=new Serializer(firestore);this._ops=[];this._committed=false;}}
  class FieldValue{static serverTimestamp(){return SERVER;}static delete(){return DELETE;}}
  class Tx{`);
source=once(source,'constructor(){this.pending=[];this.reads=0;this.id=++txSequence;this._writeBatch={};txOwned.add(this);}',
  'constructor(){this._firestore=db;this._maxAttempts=1;this._readOnlyReadTime=undefined;this._transactionIdPromise=undefined;this._prevTransactionId=undefined;this._writeBatch=db.batch();this.pending=this._writeBatch._ops;this.reads=0;this.id=++txSequence;txOwned.add(this);txChange(this);}');
source=once(source,'    doc(p){return makeRef(p);}collection(name){return collection(name);}',
  '    batch(){return new WriteBatch(this);}\n    doc(p){return makeRef(p);}collection(name){return collection(name);}');
source=once(source,'  const db=new Db();',`  const db=new Db();
  const privateClasses={CollectionReference:[Collection,'reference/collection-reference.js'],DocumentReference:[Ref,'reference/document-reference.js'],
    Query:[Query,'reference/query.js'],QuerySnapshot:[QuerySnapshot,'reference/query-snapshot.js'],DocumentSnapshot:[DocumentSnapshot,'document.js'],
    QueryDocumentSnapshot:[QueryDocumentSnapshot,'document.js'],FieldValue:[FieldValue,'field-value.js'],Timestamp:[Timestamp,'timestamp.js'],
    Transaction:[Tx,'transaction.js'],WriteBatch:[WriteBatch,'write-batch.js'],FieldPath:[FieldPath,'path.js']};
  const modules={'index.js':{Firestore:Db},'reference/query-options.js':{QueryOptions},'reference/field-filter-internal.js':{FieldFilterInternal:FieldFilter},
    'path.js':{ResourcePath,QualifiedResourcePath,FieldPath},'types.js':{defaultConverter:()=>converter},'serializer.js':{Serializer}};
  for(const [name,[ctor,file]]of Object.entries(privateClasses)){
    (modules[file]??={})[name]=ctor;
    // Retained TypeScript CommonJS output assigns exports before defining getters.
    // Redefining an existing property preserves its configurable:true descriptor.
    modules['index.js'][name]=undefined;
    Object.defineProperty(modules['index.js'],name,{enumerable:true,get(){return modules[file][name];}});
  }
  // Match the final CommonJS footer, not the intermediate getter exports.
  modules['index.js']=Object.assign(Db,modules['index.js']);
  moduleChange(modules,db);
  const assembly=prepareDocumentFlowFirestoreHost({db,modules,qualificationMaxAttempts:1});values=assembly.valueContract;`);
source=section(source,'  binding.attachWitness(witness);','  f.options.getFirestore=',`  binding.attachWitness(witness);
  const installed=assembly.install({binding}),factory=installed.factory;entry=installed.entry;
`);
source=once(source,'  return {factory,factoryClasses:', '  return {assembly,modules,classes:{Tx,WriteBatch,Serializer,Db},factory,factoryClasses:');
source=once(source,'entry.close();factory.close();binding.close();','assembly.close();binding.close();');
const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
const journeyStart=text.indexOf('async function journey(x){'),journeyEnd=text.indexOf("test('retained native query/docs/ref source pins match without imports'");
assert.ok(journeyStart>0&&journeyEnd>journeyStart);
const {journey}=await import('data:text/javascript;base64,'+Buffer.from("import assert from 'node:assert/strict';\n"+text.slice(journeyStart,journeyEnd)+'\nexport {journey};').toString('base64'));

test('retained export and batch source identities are reviewed as text without evaluating SDK',()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
  const sources=Object.fromEntries(Object.keys(host.DOCUMENT_FIRESTORE_HOST_SOURCE_PINS).map(n=>[n,fs.readFileSync(base+n)]));
  assert.equal(host.reviewDocumentFirestoreHostSources(sources).nativeQualified,false);
  sources['index.js']=Buffer.from('not the retained source');assert.throws(()=>host.reviewDocumentFirestoreHostSources(sources));
});

test('retained final CommonJS constructor and assigned data exports prepare the host without SDK evaluation',async()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
  const bytes=fs.readFileSync(base+'index.js');assert.equal(sha(bytes),host.DOCUMENT_FIRESTORE_HOST_SOURCE_PINS['index.js']);
  const retainedText=bytes.toString('utf8'),initial=retainedText.split('\n').find(line=>line.startsWith('exports.Firestore ='));
  assert.ok(retainedText.includes('const existingExports = module.exports;\nmodule.exports = Firestore;\nmodule.exports = Object.assign(module.exports, existingExports);'));
  let observed=0;
  const x=await fixture({moduleChange(modules){
    assert.equal(modules['index.js'],modules['index.js'].Firestore);
    for(const name of ['CollectionReference','DocumentReference','Query','QuerySnapshot','DocumentSnapshot','QueryDocumentSnapshot',
      'FieldPath','FieldValue','Timestamp','Transaction','WriteBatch']){
      assert.ok(initial.includes('exports.'+name+' ='));
      assert.ok(retainedText.includes('Object.defineProperty(exports, "'+name+'", { enumerable: true, get: function () { return '));
      const d=Object.getOwnPropertyDescriptor(modules['index.js'],name);
      assert.equal(d.configurable,true);assert.equal(d.enumerable,true);assert.equal(d.writable,true);
      assert.equal(Object.hasOwn(d,'get'),false);assert.equal(Object.hasOwn(d,'set'),false);
      assert.equal(d.value,modules['index.js'][name]);observed++;
    }
  }});
  assert.equal(observed,11);assert.equal(x.assembly.diagnostic().phase,'INSTALLED');
  x.close();assert.equal(x.assembly.diagnostic().closed,true);assert.equal(x.assembly.diagnostic().unsafe,false);
});

test('host assembly drives actual full application using one value contract and observed public transaction batches',async()=>{
  const x=await fixture();assert.equal(x.values,x.assembly.valueContract);
  const pending=await journey(x);await x.ledger.validate();
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+pending.approvalId).state,'consumed');
  assert.deepEqual(Object.fromEntries(['applicationWrites','trackedPaths','auditPaths','pending','unsafe'].map(k=>[k,x.ledger.diagnostic()[k]])),
    {applicationWrites:31,trackedPaths:13,auditPaths:8,pending:0,unsafe:false});
  const d=x.assembly.diagnostic();assert.ok(d.claimedTransactions>0);assert.equal(d.claimedTransactions,x.transactions.length);
  assert.equal(d.allocatedBatches,x.transactions.length);assert.equal(x.factory.diagnostic().adds,1);assert.equal(x.factory.diagnostic().updates,1);
  for(const k of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(d[k],false);
  x.close();const after=x.assembly.diagnostic();assert.equal(after.entryRestored,true);assert.equal(after.batchRestored,true);
  assert.equal(after.terminalFactoryGuardsRetained,true);assert.equal(Object.hasOwn(x.db,'runTransaction'),false);assert.equal(Object.hasOwn(x.db,'batch'),false);
  assert.throws(()=>x.db.doc('users/after-close'));assert.equal(x.f.objectEntries().length,2);
});

test('mixed public-private class identities and accessor private exports deny before application IO',async()=>{
  for(const change of [
    modules=>{const foreign=class Other{};Object.defineProperty(modules['index.js'],'Firestore',{value:foreign});},
    modules=>{Object.defineProperty(modules['path.js'],'ResourcePath',{get(){throw Error('getter must not run');}});},
    modules=>{modules['index.js']={...modules['index.js']};},
    modules=>{modules['serializer.js']={};},
    modules=>{Object.defineProperty(modules['index.js'],'CollectionReference',{configurable:false});},
    modules=>{Object.defineProperty(modules['index.js'],'CollectionReference',{enumerable:false});},
    modules=>{Object.defineProperty(modules['index.js'],'CollectionReference',{writable:false});},
    modules=>{const ctor=modules['index.js'].CollectionReference;Object.defineProperty(modules['index.js'],'CollectionReference',{get(){return ctor;}});},
    modules=>{Object.defineProperty(modules['index.js'],'CollectionReference',{set(){}});},
    modules=>{Object.defineProperty(modules['index.js'],'CollectionReference',{get(){return class Foreign{};}});}
  ])await assert.rejects(fixture({moduleChange:change}));
});

test('database collisions are preserved and other project/database scopes fail without overwriting them',async()=>{
  for(const change of [
    (m,db)=>{db._projectId='foreign-project';},(m,db)=>{db._databaseId='foreign-db';},
    (m,db)=>{db.batch=()=>{throw Error('foreign method');};},(m,db)=>{db.runTransaction=()=>{};}
  ])await assert.rejects(fixture({moduleChange:change}));
});

test('exact native-shaped callback must carry unused single-attempt observed batch for the same database',async()=>{
  for(const txChange of [tx=>{tx._maxAttempts=2;},tx=>{tx._prevTransactionId=Buffer.from([1]);},tx=>{tx._readOnlyReadTime={};},
    tx=>{tx._transactionIdPromise=Promise.resolve();},tx=>{tx._writeBatch._committed=true;},tx=>{tx._writeBatch._ops.push({});},
    tx=>{tx._writeBatch._firestore={};},tx=>{tx._writeBatch._serializer.firestore={};},
    tx=>{tx._writeBatch={...tx._writeBatch};},tx=>{tx._writeBatch._serializer={...tx._writeBatch._serializer};}
  ]){
    const x=await fixture({txChange});let invoked=false;const before=x.counters().rpcs;
    await assert.rejects(x.db.runTransaction(async()=>{invoked=true;}));assert.equal(invoked,false);assert.equal(x.counters().rpcs,before);
    assert.equal(x.assembly.diagnostic().claimedTransactions,0);assert.equal(x.assembly.diagnostic().unsafe,true);
  }
});

test('unobserved allocation cannot be substituted even with correct batch and serializer prototypes',async()=>{
  let saved;
  const x=await fixture({txChange:tx=>{tx._writeBatch=saved;}});
  // Same exact classes and same db, but bypasses the captured public batch call.
  saved=Reflect.apply(x.classes.Db.prototype.batch,x.db,[]);
  let called=false;await assert.rejects(x.db.runTransaction(async()=>{called=true;}));assert.equal(called,false);assert.equal(x.counters().rpcs,1);
});

test('retained export constructor prototype converter and database descriptor drift deny before dispatch',async()=>{
  for(const change of [
    x=>{x.modules['transaction.js'].Transaction=class Foreign{};},
    x=>{x.classes.Serializer.prototype.foreign=true;},
    x=>{x.modules['types.js'].defaultConverter=()=>({});},
    x=>{const ctor=x.modules['index.js'].CollectionReference;Object.defineProperty(x.modules['index.js'],'CollectionReference',{get(){return ctor;}});},
    x=>{Object.defineProperty(x.modules['index.js'],'CollectionReference',{configurable:false});},
    x=>{x.db._databaseId='other';},
    x=>{x.classes.Tx.prototype.commit=async()=>{};}
  ]){
    const x=await fixture(),before=x.counters().rpcs;change(x);let called=false;
    await assert.rejects(x.db.runTransaction(async()=>{called=true;}));assert.equal(called,false);assert.equal(x.counters().rpcs,before);
  }
});

test('original callback error survives while closure is reported separately and no retry occurs',async()=>{
  const x=await fixture(),expected=Error('synthetic original callback failure');let calls=0;
  await assert.rejects(x.db.runTransaction(async()=>{calls++;throw expected;}),error=>error===expected);
  assert.equal(calls,1);assert.equal(x.transactions.length,1);assert.equal(x.counters().rpcs,1);
  assert.throws(()=>x.db.collection('sensitiveDownloadApprovals'),'failed transaction poisons later factory work');
  assert.throws(()=>x.assembly.close());const d=x.assembly.diagnostic();assert.ok(d.closure.includes('ENTRY_CLOSE'));assert.equal(d.entryRestored,true);
  assert.equal(d.batchRestored,true);assert.equal(d.executionReady,false);
});

test('ownership changes after callback entry cannot reach a commit through another batch or database',async()=>{
  for(const change of [tx=>{tx._firestore={};},tx=>{tx._maxAttempts=2;},tx=>{tx._writeBatch={...tx._writeBatch};},
    tx=>{tx._writeBatch._ops=[];},tx=>{tx._writeBatch._serializer.firestore={};}]){
    const x=await fixture(),before=x.counters().rpcs;
    await assert.rejects(x.db.runTransaction(async tx=>{change(tx);return 'unchanged original result';}));
    assert.equal(x.counters().rpcs,before);assert.equal(x.assembly.diagnostic().unsafe,true);
  }
});

test('closure while callback is pending poisons later commit and can restore only after settlement',async()=>{
  const x=await fixture();let release,ready;const begun=new Promise(r=>ready=r),held=new Promise(r=>release=r);
  const run=x.db.runTransaction(async tx=>{const ref=x.db.doc(x.plan.vaultPath);ready();await held;tx.set(ref,{state:'no-dispatch'});});
  await begun;assert.throws(()=>x.assembly.close());assert.equal(x.assembly.diagnostic().closed,false);release();await assert.rejects(run);
  assert.throws(()=>x.assembly.close());assert.equal(x.counters().rpcs,1);assert.equal(x.assembly.diagnostic().batchRestored,true);
});

test('foreign batch replacement is never overwritten during shutdown',async()=>{
  const x=await fixture(),foreign=()=>{};Object.defineProperty(x.db,'batch',{value:foreign,configurable:true});
  assert.throws(()=>x.assembly.close());assert.equal(x.db.batch,foreign);assert.equal(x.assembly.diagnostic().batchRestored,false);
  assert.ok(x.assembly.diagnostic().closure.includes('BATCH_RESTORE_CONFLICT'));
});

test('second assembly or install cannot take over the leased client',async()=>{
  const x=await fixture();assert.throws(()=>host.prepareDocumentFlowFirestoreHost({db:x.db,modules:x.modules,qualificationMaxAttempts:1}));
  assert.throws(()=>x.assembly.install({binding:x.binding}));assert.equal(x.counters().rpcs,1);
});
