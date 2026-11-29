import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createDocumentUploadReaderContainment as prepare} from '../tools/package6-document-upload-reader-containment-source.mjs';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
function setup(read){
  const body=new Readable({read}), controller=new AbortController(), failures=[];
  const original=Object.getOwnPropertyDescriptor(body,'_read');
  const scope=prepare({body,signal:controller.signal,onFailure:error=>failures.push(error)});
  return {body,controller,failures,scope,original};
}
function noCredit(scope){const d=scope.diagnostic();for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','transportClosureProven','streamClosureProven'])assert.equal(d[key],false);}
const consume=async body=>{for await(const unused of body)void unused;};

test('successful real memory Readable is observed through end, close and request settlement without an extra reader',async()=>{
  const x=setup(async function(){await Promise.resolve();this.push(Buffer.from('%PDF-test'));this.push(null);});
  const value={status:200};let supplied=0;
  const actual=x.scope.dispatch(async signal=>{assert.equal(signal.aborted,false);for await(const b of x.body)supplied+=b.length;return value;});
  assert.equal(await actual,value);assert.equal(supplied,9);assert.deepEqual(x.failures,[]);
  const d=x.scope.diagnostic();assert.equal(d.readCalls,1);assert.equal(d.settled,true);assert.equal(d.bodyEndObserved,true);
  assert.equal(d.bodyCloseObserved,true);assert.equal(d.abortRequested,false);noCredit(x.scope);
  x.scope.close();assert.deepEqual(Object.getOwnPropertyDescriptor(x.body,'_read'),x.original);
  assert.equal(x.scope.diagnostic().hooksRestored,true);
});

test('async reader rejection aborts the matching request and preserves original error instead of abort error',async()=>{
  const primary=Error('original upstream failure'),secondary=Error('transport aborted');
  const x=setup(async function(){await Promise.resolve();throw primary;});let seenSignal,bodyError;
  x.body.on('error',error=>bodyError=error);
  const result=x.scope.dispatch(signal=>new Promise((resolve,reject)=>{
    seenSignal=signal;signal.addEventListener('abort',()=>reject(secondary),{once:true});x.body.resume();
  }));
  await assert.rejects(result,error=>error===primary);await tick();
  assert.equal(bodyError,primary);assert.equal(seenSignal.reason,primary);assert.deepEqual(x.failures,[primary]);
  assert.equal(x.scope.diagnostic().settled,true);assert.equal(x.scope.diagnostic().pendingReads,0);
  assert.equal(x.scope.diagnostic().bodyEndObserved,false);noCredit(x.scope);x.scope.close();
});

test('synchronous reader throw and direct request rejection both fail and destroy without process-level error escape',async()=>{
  for(const kind of ['sync','request']){
    const primary=Error(kind);const x=setup(function(){throw primary;});
    const result=x.scope.dispatch(async signal=>{
      if(kind==='request')throw primary;
      return new Promise((resolve,reject)=>{signal.addEventListener('abort',()=>reject(signal.reason),{once:true});x.body.resume();});
    });
    await assert.rejects(result,error=>error===primary);await tick();assert.deepEqual(x.failures,[primary]);
    assert.equal(x.scope.diagnostic().settled,true);x.scope.close();
  }
});

test('abort during pending read retains guard until that read settles and never restarts it',async()=>{
  const gate=deferred(),started=deferred(),primary=Error('cancel pending read');let calls=0,latePush;
  const x=setup(async function(){calls++;started.resolve();await gate.promise;latePush=this.push(Buffer.from('late'));});
  const guarded=x.body._read;
  const result=x.scope.dispatch(signal=>new Promise((resolve,reject)=>{
    signal.addEventListener('abort',()=>reject(signal.reason),{once:true});x.body.resume();
  }));
  await started.promise;x.controller.abort(primary);await assert.rejects(result,error=>error===primary);await tick();
  assert.equal(x.scope.diagnostic().pendingReads,1);assert.equal(x.scope.diagnostic().bodyCloseObserved,true);
  assert.equal(x.scope.diagnostic().settled,false);assert.throws(()=>x.scope.close());assert.equal(x.body._read,guarded);
  x.body._read(1);assert.equal(calls,1);gate.resolve();await tick();assert.equal(latePush,false);assert.equal(x.body.readableLength,0);
  assert.equal(x.scope.diagnostic().pendingReads,0);assert.equal(x.scope.diagnostic().settled,true);x.scope.close();
});

test('ignored transport abort is not silently counted as closure, even though caller promptly receives failure',async()=>{
  const transport=deferred(),primary=Error('reader error');const x=setup(async function(){throw primary;});
  const result=x.scope.dispatch(()=>{x.body.resume();return transport.promise;});
  await assert.rejects(result,error=>error===primary);await tick();
  assert.equal(x.scope.diagnostic().requestSettled,false);assert.equal(x.scope.diagnostic().bodyCloseObserved,true);
  assert.throws(()=>x.scope.close());assert.equal(x.scope.diagnostic().hooksRestored,false);
  transport.resolve({status:200});await tick();assert.equal(x.scope.diagnostic().settled,true);
  await assert.rejects(result,error=>error===primary);x.scope.close();noCredit(x.scope);
});

test('early response cannot release success ahead of reader/end/close and a late read failure wins',async()=>{
  const primary=Error('late body failure');const x=setup(async function(){await Promise.resolve();throw primary;});
  let resolved=false;const result=x.scope.dispatch(async()=>({status:200}));
  result.then(()=>resolved=true,()=>{});await tick();assert.equal(resolved,false);assert.equal(x.scope.diagnostic().requestSettled,true);
  x.body.resume();await assert.rejects(result,error=>error===primary);await tick();assert.equal(resolved,false);
  assert.equal(x.scope.diagnostic().settled,true);x.scope.close();
});

test('concurrent read reentry fails without invoking the reader a second time',async()=>{
  const gate=deferred();let calls=0;const x=setup(async function(){calls++;await gate.promise;});
  const result=x.scope.dispatch(async signal=>new Promise((resolve,reject)=>signal.addEventListener('abort',()=>reject(signal.reason),{once:true})));
  x.body._read(1);x.body._read(1);await assert.rejects(result,/P6_UPLOAD_READER_CONTAINMENT_DENIED/);
  assert.equal(calls,1);gate.resolve();await tick();assert.equal(x.scope.diagnostic().pendingReads,0);x.scope.close();
});

test('already aborted admission dispatches nothing and stale reader guard never starts more work',async()=>{
  const primary=Error('already cancelled'),controller=new AbortController();controller.abort(primary);
  let calls=0,requests=0;const body=new Readable({async read(){calls++;}}),failures=[];
  const scope=prepare({body,signal:controller.signal,onFailure:error=>failures.push(error)});const saved=body._read;
  await assert.rejects(scope.dispatch(async()=>{requests++;}),error=>error===primary);await tick();scope.close();saved.call(body,1);
  assert.equal(requests,0);assert.equal(calls,0);assert.deepEqual(failures,[primary]);
  assert.throws(()=>prepare({body,signal:controller.signal,onFailure:()=>{}}));
});

test('foreign reader replacement is preserved and cannot claim restored hooks',async()=>{
  const x=setup(async function(){this.push(null);});await x.scope.dispatch(async()=>{await consume(x.body);return 200;});
  const foreign=()=>{};Object.defineProperty(x.body,'_read',{value:foreign,configurable:true});
  assert.throws(()=>x.scope.close());assert.equal(x.body._read,foreign);assert.equal(x.scope.diagnostic().restorationConflict,true);
  assert.equal(x.scope.diagnostic().hooksRestored,false);noCredit(x.scope);
});

test('untrusted instance/getter/destroy and malformed signal are refused before invoking them',()=>{
  let invoked=0;
  for(const modify of [b=>new Proxy(b,{get(){invoked++;throw Error('proxy');}}),
    b=>{Object.defineProperty(b,'_read',{get(){invoked++;},configurable:true});return b;},
    b=>{b.destroy=()=>{invoked++;};return b;},b=>{b._destroy=()=>{invoked++;};return b;}]){
    const body=modify(new Readable({async read(){invoked++;}}));
    assert.throws(()=>prepare({body,signal:new AbortController().signal,onFailure:()=>{}}));
  }
  assert.throws(()=>prepare({body:new Readable({async read(){invoked++;}}),signal:{},onFailure:()=>{}}));assert.equal(invoked,0);
});

test('poison-notification error is recorded without replacing the primary or abandoning abort/destroy',async()=>{
  const primary=Error('original'),body=new Readable({async read(){throw primary;}});
  const scope=prepare({body,signal:new AbortController().signal,onFailure(){throw Error('notification');}});
  const result=scope.dispatch(async()=>consume(body));await assert.rejects(result,error=>error===primary);await tick();
  assert.equal(scope.diagnostic().notificationFailed,true);assert.equal(scope.diagnostic().settled,true);scope.close();
});

test('reader cannot run before dispatch and successful prior receipt cannot be reused by a second dispatch',async()=>{
  let calls=0,requests=0;const x=setup(async function(){calls++;this.push(null);});
  x.body._read(1);await assert.rejects(x.scope.dispatch(async()=>{requests++;}),/P6_UPLOAD_READER_CONTAINMENT_DENIED/);
  await tick();assert.equal(calls,0);assert.equal(requests,0);x.scope.close();
  const y=setup(async function(){this.push(null);});
  assert.equal(await y.scope.dispatch(async()=>{await consume(y.body);return 'first result';}),'first result');
  await assert.rejects(y.scope.dispatch(async()=>{requests++;}),/P6_UPLOAD_READER_CONTAINMENT_DENIED/);
  assert.equal(requests,0);assert.equal(y.scope.diagnostic().failed,true);y.scope.close();
});

test('saved reader invocation after observed body close poisons the scope without starting a new read',async()=>{
  let calls=0;const x=setup(async function(){calls++;this.push(null);}),guard=x.body._read;
  await x.scope.dispatch(async()=>consume(x.body));guard.call(x.body,1);
  assert.equal(calls,1);assert.equal(x.scope.diagnostic().failed,true);assert.equal(x.failures.length,1);x.scope.close();
});
