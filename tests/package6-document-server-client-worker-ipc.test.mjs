// Injected EventEmitter, send callback and virtual timer checks only.
// No native process/IPC/network/SDK or real timer waits.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createDocumentServerClientWorkerIpc} from '../tools/package6-document-server-client-worker-ipc.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';

function fixture({sendThrow=false,sendResult=true,disconnectThrow=false,noDisconnect=false}={}){
  const startedAtMs=1000000,nonce='a'.repeat(32),cases=createDocumentServerClientIntakeFixture({startedAtMs}).cases;
  let stamp=startedAtMs,ids=0;const timers=new Map(),sends=[],callbacks=[],unrelated=[];
  class Channel extends EventEmitter{
    connected=true;
    send(encoded,cb){sends.push(encoded);if(sendThrow)throw Error('injected-send');callbacks.push(cb);return sendResult;}
    disconnect(){if(disconnectThrow)throw Error('injected-disconnect');if(!noDisconnect)queueMicrotask(()=>{this.connected=false;this.emit('disconnect');});}
  }
  const channel=new Channel(),other=()=>unrelated.push('message');channel.on('message',other);
  const api=createDocumentServerClientWorkerIpc({channel,nonce,startedAtMs,now:()=>stamp,
    setTimer(fn,ms){const id=++ids;timers.set(id,{fn,ms});return id;},clearTimer(id){timers.delete(id);}});
  const request=n=>JSON.stringify({version:1,type:'TAKE_SERVER_RECEIPT',nonce,sequence:n,caseId:cases[n-1].id});
  const reply=n=>JSON.stringify({version:1,type:'SERVER_RECEIPT',nonce,sequence:n,caseId:cases[n-1].id,
    receipt:{caseId:cases[n-1].id,route:cases[n-1].route,responseBytes:120,statusCode:n===7?504:[4,5,8].includes(n)?403:200,nativeQualified:false}});
  return {api,channel,other,timers,sends,callbacks,request,reply,setNow:value=>{stamp=value;},deadline:startedAtMs+240000,
    fire(){const values=[...timers.values()];timers.clear();for(const {fn}of values)fn();}};
}
async function deliver(x,n,{replyFirst=false}={}){
  const p=x.api.request(x.request(n));
  if(replyFirst){x.channel.emit('message',x.reply(n));x.callbacks[n-1](null);}
  else{x.callbacks[n-1](null);x.channel.emit('message',x.reply(n));}
  assert.equal(await p,x.reply(n));
}

test('eight exact receipts wait for send callback, accept backpressure once and close only owned listeners',async()=>{
  const x=fixture({sendResult:false});
  for(let n=1;n<=8;n++)await deliver(x,n,{replyFirst:n%2===1});
  assert.equal(x.sends.length,8);assert.equal(x.timers.size,0);
  const closing=x.api.close();assert.equal(x.api.close(),closing);await closing;
  assert.deepEqual(x.channel.listeners('message'),[x.other]);assert.equal(x.channel.listenerCount('disconnect'),0);
  assert.equal(x.channel.listenerCount('error'),0);assert.equal(x.timers.size,0);
  assert.deepEqual(x.api.diagnostic(),{state:'CLOSED',unsafe:false,attempted:8,pending:false,
    outstandingSendCallbacks:0,disconnectObserved:true,nativeQualified:false,executionReady:false,processShutdownProven:false});
});

test('request grammar, byte bound and concurrent calls fail closed without retry',async()=>{
  for(const input of ['{}','not-json','x'.repeat(513),x=>x.request(2),x=>x.request(1).replace('a'.repeat(32),'b'.repeat(32)),
    x=>JSON.stringify({...JSON.parse(x.request(1)),extra:true})]){
    const x=fixture();await assert.rejects(x.api.request(typeof input==='function'?input(x):input));
    assert.equal(x.sends.length,0);await assert.rejects(x.api.request(x.request(1)));await x.api.close();
  }
  const x=fixture(),first=assert.rejects(x.api.request(x.request(1)));
  await assert.rejects(x.api.request(x.request(1)));await first;assert.equal(x.sends.length,1);
  x.callbacks[0](null);await assert.rejects(x.api.close()); // late callback is retained as a distinct failure
});

test('wrong, oversized, duplicate, unsolicited and late replies never become confirmed receipts',async()=>{
  for(const make of [x=>'{}',x=>'x'.repeat(2049),x=>x.reply(2),x=>x.reply(1).replace('a'.repeat(32),'b'.repeat(32)),
    x=>JSON.stringify({...JSON.parse(x.reply(1)),receipt:{...JSON.parse(x.reply(1)).receipt,statusCode:403}})]){
    const x=fixture(),p=assert.rejects(x.api.request(x.request(1)));x.callbacks[0](null);x.channel.emit('message',make(x));await p;
    assert.equal(x.sends.length,1);await x.api.close();
  }
  const x=fixture(),p=assert.rejects(x.api.request(x.request(1)));
  x.channel.emit('message',x.reply(1));x.channel.emit('message',x.reply(1));await p;x.callbacks[0](null);await assert.rejects(x.api.close());
  const y=fixture();y.channel.emit('message',y.reply(1));await assert.rejects(y.api.close());
  const z=fixture();await deliver(z,1);z.channel.emit('message',z.reply(1));await assert.rejects(z.api.close());
});

test('send exceptions, callback failures and duplicate callback cannot produce success or resends',async()=>{
  const x=fixture({sendThrow:true});await assert.rejects(x.api.request(x.request(1)),{code:'SEND_THROW'});await x.api.close();assert.equal(x.sends.length,1);
  const y=fixture(),p=assert.rejects(y.api.request(y.request(1)),{code:'SEND_FAILED'});y.callbacks[0](Error('synthetic'));await p;await y.api.close();
  const z=fixture(),q=assert.rejects(z.api.request(z.request(1)));z.callbacks[0](null);z.callbacks[0](null);await q;await z.api.close();
  const invalid=fixture({sendResult:null});await assert.rejects(invalid.api.request(invalid.request(1)),{code:'SEND_RESULT'});
  invalid.callbacks[0](null);await assert.rejects(invalid.api.close());
  const w=fixture();
  w.channel.send=()=>null;await assert.rejects(w.api.request(w.request(1)),{code:'CHANNEL_CHANGED'});await assert.rejects(w.api.close());
});

test('request timeout and unexpected channel error/disconnect preserve failure and require closure proof',async()=>{
  const x=fixture(),p=assert.rejects(x.api.request(x.request(1)),{code:'TIMEOUT'});x.callbacks[0](null);
  assert.equal([...x.timers.values()][0].ms,15000);x.fire();await p;await x.api.close();
  for(const name of ['error','disconnect']){
    const y=fixture(),q=assert.rejects(y.api.request(y.request(1)));y.callbacks[0](null);
    if(name==='disconnect')y.channel.connected=false;y.channel.emit(name,Error('synthetic'));await q;await y.api.close();
  }
  const z=fixture();z.setNow(z.deadline-9);const q=assert.rejects(z.api.request(z.request(1)));assert.equal([...z.timers.values()][0].ms,9);
  z.callbacks[0](null);z.setNow(z.deadline);z.fire();await q;const c=assert.rejects(z.api.close());await c;
});

test('missing disconnect and failed closure retain separate primary and closure errors without claiming shutdown',async()=>{
  for(const options of [{noDisconnect:true},{disconnectThrow:true}]){
    const x=fixture(options),p=assert.rejects(x.api.request(x.request(1)),{code:'SEND_FAILED'});
    x.callbacks[0](Error('synthetic-send'));await p;
    const c=x.api.close(),assertion=assert.rejects(c,error=>error instanceof AggregateError&&error.errors.some(e=>e.code==='DISCONNECT_UNPROVEN'));
    x.fire();await assertion;assert.equal(x.api.diagnostic().state,'UNCLOSED');assert.equal(x.api.diagnostic().processShutdownProven,false);
    assert.deepEqual(x.channel.listeners('message'),[x.other]);
  }
  const x=fixture(),p=assert.rejects(x.api.request(x.request(1)));const c=assert.rejects(x.api.close());
  await p;await c;assert.equal(x.api.diagnostic().outstandingSendCallbacks,1);
  const y=fixture();await deliver(y,1);y.channel.connected=undefined;
  const closing=assert.rejects(y.api.close());y.fire();await closing;
  assert.equal(y.api.diagnostic().state,'UNCLOSED');
});
