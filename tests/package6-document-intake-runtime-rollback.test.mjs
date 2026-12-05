// Exact retained rollback METHOD literal with injected memory ports, never SDK
// graph evaluation or IO. These checks do not confer native closure credit.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createDocumentIntakeRollbackDrain,createDocumentIntakeRollbackWitnessPort,reviewDocumentIntakeRollbackSources} from '../tools/package6-document-intake-runtime-rollback.mjs';
const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const sources={transaction:fs.readFileSync(retained+'transaction.js'),index:fs.readFileSync(retained+'index.js')};
const reviewed=reviewDocumentIntakeRollbackSources(sources);
const rollback=new Function('trace_util_1','logger_1',`return({${reviewed.rollbackSource}}).rollback;`)
  ({SPAN_NAME_TRANSACTION_ROLLBACK:'synthetic-span'},{logger(){}});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return{promise,resolve,reject};};
function fixture({request,method=rollback,id=Buffer.from([1,2,3])}={}){
  const calls=[],transport=deferred(),started=deferred();let savedShadow;
  class Db{
    constructor(){this.formattedName='projects/pal-safety-hub-staging/databases/(default)';this._traceUtil={startActiveSpan:(name,fn)=>fn()};}
    request(...args){calls.push(args);savedShadow=this.request;started.resolve();return request?request(...args):transport.promise;}
  }
  const db=new Db(),port=createDocumentIntakeRollbackWitnessPort(db,Db.prototype.request);
  Object.defineProperty(db,'request',{value:function(...args){port.assertHealthy();return port.request(this,args);},configurable:false,writable:false});port.seal();
  const prior=Object.getOwnPropertyDescriptor(db,'request'),tx={_firestore:db,_maxAttempts:1,_readOnlyReadTime:undefined,
    _requestTag:'synthetic-tag',_transactionIdPromise:Promise.resolve(id),_prevTransactionId:undefined};
  tx._writeBatch={_firestore:db,_ops:[],_committed:false};
  const drain=createDocumentIntakeRollbackDrain({db,transaction:tx,rollback:method});
  return{db,tx,drain,transport,started,calls,prior,id,get shadow(){return savedShadow;}};
}

test('source pins identify detached rollback and promise-returning request without SDK graph evaluation',()=>{
  assert.match(reviewed.rollbackSource,/\.request\('rollback', request, this\._requestTag\)/);
  assert.match(reviewed.requestSource,/const \[result\] = await gapicClient\[methodName\]/);
  assert.equal(reviewed.nativeQualified,false);
  for(const key of Object.keys(sources))assert.throws(()=>reviewDocumentIntakeRollbackSources({...sources,[key]:Buffer.concat([sources[key],Buffer.from('\n')])}));
});

test('exact retained rollback cannot finish the drain before its associated request settles',async()=>{
    const f=fixture();let done=false;
    const run=f.drain.run().then(()=>{done=true;});await f.started.promise;await Promise.resolve();await Promise.resolve();
    assert.equal(done,false);assert.equal(f.drain.diagnostic().active,true);assert.equal(f.drain.diagnostic().settled,false);
    assert.equal(f.calls.length,1);assert.equal(f.calls[0][1].transaction,f.id);assert.equal(f.tx._transactionIdPromise,undefined);
    f.transport.resolve({});await run;assert.equal(done,true);assert.equal(f.drain.diagnostic().observerReleased,false);
    assert.deepEqual(Object.getOwnPropertyDescriptor(f.db,'request'),f.prior);f.drain.close();
    assert.equal(f.drain.diagnostic().observerReleased,true);assert.equal(f.drain.diagnostic().terminalRequestGuardRetained,true);
    assert.equal(f.drain.diagnostic().unsafe,false);for(const k of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(f.drain.diagnostic()[k],false);
    assert.doesNotMatch(JSON.stringify(f.drain.diagnostic()),/synthetic-tag|010203/);
});

test('rejected detached request remains terminal despite retained SDK swallowing its rejection',async()=>{
  const f=fixture();const run=f.drain.run();await f.started.promise;f.transport.reject(Error('SYNTHETIC_PRIVATE_TRANSPORT'));
  await assert.rejects(run);assert.equal(f.drain.diagnostic().settled,true);assert.equal(f.drain.diagnostic().unsafe,true);
  assert.equal(f.drain.diagnostic().primary,'ROLLBACK_REJECTED');await assert.rejects(f.drain.run());assert.equal(f.calls.length,1);
  assert.throws(()=>f.drain.close());assert.doesNotMatch(JSON.stringify(f.drain.diagnostic()),/SYNTHETIC_PRIVATE/);
});

test('wrong method tag transaction or repeated request fails without authority or another dispatch',async()=>{
  for(const change of [args=>args[0]='commit',args=>args[2]='other-tag',args=>args[1].database='projects/other/databases/(default)',
    args=>args[1].transaction=Buffer.from([1,2,3]),args=>args.push([])]){
    const f=fixture({method:async function(){const id=await this._transactionIdPromise;this._transactionIdPromise=undefined;this._prevTransactionId=id;
      const args=['rollback',{database:this._firestore.formattedName,transaction:id},this._requestTag];change(args);await this._firestore.request(...args);}});
    await assert.rejects(f.drain.run());assert.equal(f.calls.length,0);assert.equal(f.drain.diagnostic().unsafe,true);
  }
  const g=fixture({request:()=>Promise.resolve({}),method:async function(){await Reflect.apply(rollback,this,[]);await this._firestore.request('rollback',
    {database:this._firestore.formattedName,transaction:this._prevTransactionId},this._requestTag);}});
  await assert.rejects(g.drain.run());assert.equal(g.calls.length,1);
});

test('write drift closure while pending and request mutation prevent a successful drain',async()=>{
  for(const change of [f=>f.tx._writeBatch._ops.push({}),f=>{f.tx._writeBatch._committed=true;},f=>{f.id[0]=9;},f=>{try{f.drain.close();}catch{}}]){
    const f=fixture();const run=f.drain.run();await f.started.promise;change(f);f.transport.resolve({});await assert.rejects(run);
    assert.equal(f.drain.diagnostic().unsafe,true);assert.equal(f.calls.length,1);
  }
  const f=fixture();f.tx._writeBatch._ops.push({});await assert.rejects(f.drain.run());assert.equal(f.calls.length,0);
  const g=fixture({method:async function(){}});await assert.rejects(g.drain.run());assert.equal(g.calls.length,0);
});

test('immutable witness stays installed and old observer cannot be reused after release',async()=>{
  const f=fixture();const run=f.drain.run();await f.started.promise;const other=()=>Promise.resolve({});
  assert.throws(()=>Object.defineProperty(f.db,'request',{value:other,configurable:true}));f.transport.resolve({});await run;f.drain.close();
  assert.notEqual(f.db.request,other);assert.deepEqual(Object.getOwnPropertyDescriptor(f.db,'request'),f.prior);
  const g=fixture();const completed=g.drain.run();await g.started.promise;const stale=g.shadow;g.transport.resolve({});await completed;g.drain.close();
  assert.throws(()=>stale.call(g.db,'rollback',g.calls[0][1],'synthetic-tag'));assert.equal(g.drain.diagnostic().unsafe,true);assert.equal(g.calls.length,1);
});
