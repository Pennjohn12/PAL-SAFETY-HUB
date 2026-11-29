import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {reviewDocumentFirestoreEntrySource,installDocumentFlowFirestoreEntry} from '../tools/package6-document-flow-runtime-firestore-entry-source.mjs';
import {reviewTransactionHookSources} from '../tools/package6-document-flow-runtime-transaction-hook-source.mjs';
const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const index=fs.readFileSync(retained+'index.js');
const publicSource=reviewDocumentFirestoreEntrySource(index).methodSource;
const onceSource=reviewTransactionHookSources({transaction:fs.readFileSync(retained+'transaction.js'),writeBatch:fs.readFileSync(retained+'write-batch.js')}).runOnceSource;
// Only exact hash-validated METHOD LITERALS run with fake ports. No native SDK
// module, class, dependency graph or backend is evaluated or constructed.
const once=new Function('logger_1',`return ({${onceSource}}).runTransactionOnce;`)({logger(){}});
function fixture({commit,initialize,optionsFor,outer}={}){
  const events=[],intent=[],refs=new WeakMap(),ref={},result=Object.freeze({original:true});let tx,entry;
  refs.set(ref,{path:'newHireIntakes/model',defaultConverter:true});
  class ModelTransaction{
    constructor(db,tag,options){this._firestore=db;this._writeBatch={};this._maxAttempts=options.maxAttempts;tx=this;events.push('allocated');}
    create(r,value){intent.push(value);return this;}
    set(r,value){intent.push(value);return this;}
    update(r,value){intent.push(value);return this;}
    delete(){throw Error('DELETE');}
    async commit(){events.push('commit');return commit?.();}
    async rollback(){events.push('rollback');}
    runTransactionOnce(callback){events.push('once');return Reflect.apply(once,this,[callback]);}
    runTransaction(callback){events.push('native-outer');return this.runTransactionOnce(callback);}
  }
  const validate={validateFunction:(k,v)=>assert.equal(typeof v,'function'),validateObject:(k,v)=>assert.equal(typeof v,'object'),
    validateBoolean(){},validateInteger:(k,v)=>assert.equal(v,1),validateTimestamp(){}};
  const original=new Function('validate_1','util_1','transaction_1',`return ({${publicSource}}).runTransaction;`)
    (validate,{requestTag:()=> 'synthetic-tag'},{Transaction:ModelTransaction});
  class ModelFirestore{async initializeIfNeeded(){events.push('initialize');return initialize?.();}}
  Object.defineProperty(ModelFirestore.prototype,'runTransaction',{value:outer??original,writable:true,configurable:true});
  const db=new ModelFirestore(),binding={async run(input){events.push('binding');return input.action();}};
  const methods=Object.fromEntries(['create','set','update','delete','commit','rollback','runTransactionOnce'].map(k=>[k,ModelTransaction.prototype[k]]));
  const config={methods,binding,resolveReference:r=>refs.get(r),snapshotValue:v=>Object.freeze({...v}),admit:t=>t===tx&&t._firestore===db&&t._maxAttempts===1};
  const contract={firestorePrototype:ModelFirestore.prototype,runTransaction:ModelFirestore.prototype.runTransaction,
    optionsFor:t=>optionsFor?optionsFor(t,config,db):config};
  entry=installDocumentFlowFirestoreEntry({db,contract,qualificationMaxAttempts:1});
  return {db,ref,result,events,intent,entry,contract,get tx(){return tx;}};
}
test('public entry exact source drift is rejected without SDK graph evaluation',()=>{
  assert.throws(()=>reviewDocumentFirestoreEntrySource(Buffer.concat([index,Buffer.from('\n')])));
  assert.match(publicSource,/new transaction_1.Transaction/);assert.match(publicSource,/initializeIfNeeded/);
});
test('original public SDK method allocates once and captures callback without nested runOnce',async()=>{
  const x=fixture();assert.equal(await x.db.runTransaction(async tx=>{assert.equal(tx,x.tx);tx.create(x.ref,{n:1});return x.result;}),x.result);
  assert.deepEqual(x.events,['allocated','initialize','native-outer','once','binding','commit']);
  assert.equal(x.entry.diagnostic().completed,1);assert.equal(x.entry.diagnostic().qualificationMaxAttempts,1);
  x.entry.close();assert.equal(Object.hasOwn(x.db,'runTransaction'),false);
  for(const k of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(x.entry.diagnostic()[k],false);
});
test('only the explicit qualification cap is supported; caller options are not mutated',async()=>{
  const x=fixture(),options=Object.freeze({maxAttempts:1});await x.db.runTransaction(async tx=>tx.create(x.ref,{n:1}),options);
  assert.deepEqual(options,{maxAttempts:1});
  for(const options of [{maxAttempts:2},{readOnly:true},{maxAttempts:1,other:1}]){
    const y=fixture();await assert.rejects(y.db.runTransaction(async()=>{},options));assert.equal(y.events.length,0);
  }
});
test('initialization failure preserves exact original error and does not invoke callback',async()=>{
  const primary=Error('PRIVATE_INITIALIZE'),x=fixture({initialize:()=>{throw primary;}});let callbacks=0;
  await assert.rejects(x.db.runTransaction(async()=>callbacks++),error=>error===primary);
  assert.equal(callbacks,0);assert.equal(x.events.includes('commit'),false);assert.doesNotMatch(JSON.stringify(x.entry.diagnostic()),/PRIVATE/);
});
test('callback rejection preserves original error and records detached rollback uncertainty',async()=>{
  const primary=Error('PRIVATE_CALLBACK'),x=fixture();
  await assert.rejects(x.db.runTransaction(async()=>{throw primary;}),error=>error===primary);
  assert.equal(x.events.includes('commit'),false);assert.equal(x.events.filter(e=>e==='rollback').length,1);
  assert.ok(x.entry.diagnostic().closure.includes('HOOK_UNCERTAIN'));
});
test('entry close during callback prevents later commit, without restoring pending entry',async()=>{
  let release,started;const ready=new Promise(r=>started=r),wait=new Promise(r=>release=r),x=fixture();
  const run=x.db.runTransaction(async tx=>{tx.create(x.ref,{n:1});started();await wait;});await ready;
  assert.throws(()=>x.entry.close());assert.equal(x.entry.diagnostic().active,true);assert.equal(x.entry.diagnostic().restored,false);
  release();await assert.rejects(run);assert.equal(x.events.includes('commit'),false);
});
test('competing entry poisons pending owner without allowing a second allocation or commit',async()=>{
  let release,started;const ready=new Promise(r=>started=r),wait=new Promise(r=>release=r),x=fixture();
  const first=x.db.runTransaction(async tx=>{tx.create(x.ref,{n:1});started();await wait;});await ready;
  await assert.rejects(x.db.runTransaction(async()=>{}));release();await assert.rejects(first);
  assert.equal(x.events.filter(e=>e==='allocated').length,1);assert.equal(x.events.includes('commit'),false);
});
test('foreign receiver and changed public method refuse before native allocation',async()=>{
  const x=fixture();await assert.rejects(x.db.runTransaction.call({},async()=>{}));assert.equal(x.events.length,0);
  const y=fixture();y.contract.firestorePrototype.runTransaction=()=>Promise.resolve();
  await assert.rejects(y.db.runTransaction(async()=>{}));assert.equal(y.events.length,0);
});
test('hook config getters/substitution are denied without getter execution',async()=>{
  for(const mode of ['getter','substitute']){
    let getters=0;const x=fixture({optionsFor:(tx,config)=>{
      if(mode==='substitute')return {...config,transaction:{}};
      const result={...config};Object.defineProperty(result,'binding',{enumerable:true,get(){getters++;return config.binding;}});return result;
    }});
    await assert.rejects(x.db.runTransaction(async tx=>tx.create(x.ref,{n:1})));
    assert.equal(getters,0);assert.equal(x.events.includes('commit'),false);
  }
});
test('descriptor restoration conflict preserves other owner and reports uncertainty',async()=>{
  const x=fixture(),other=()=>Promise.resolve();Object.defineProperty(x.db,'runTransaction',{value:other,configurable:true});
  assert.throws(()=>x.entry.close());assert.equal(x.db.runTransaction,other);assert.equal(x.entry.diagnostic().restored,false);
  assert.ok(x.entry.diagnostic().closure.includes('RESTORE_CONFLICT'));
});

test('stale prior public entry blocks successor commit while its callback is pending',async()=>{
  const x=fixture(),old=x.db.runTransaction;
  await old.call(x.db,async tx=>tx.create(x.ref,{n:1}));x.entry.close();
  const successor=installDocumentFlowFirestoreEntry({db:x.db,contract:x.contract,qualificationMaxAttempts:1});
  let release,started;const wait=new Promise(r=>release=r),ready=new Promise(r=>started=r);
  const pending=x.db.runTransaction(async tx=>{tx.create(x.ref,{n:2});started();await wait;});await ready;
  await assert.rejects(old.call(x.db,async()=>{}));release();await assert.rejects(pending);
  assert.equal(x.events.filter(e=>e==='commit').length,1,'only the first successful generation may commit');
  assert.equal(successor.diagnostic().unsafe,true);
});
