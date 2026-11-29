// Actual eight-case server/controller/client driver plus JR's existing IPC and
// final decoder. All channels, native exports, database and IO remain modeled.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {createDocumentIntakeClientSession} from '../tools/package6-document-intake-runtime-client-session.mjs';
import {createDocumentServerClientWorkerIpc} from '../tools/package6-document-server-client-worker-ipc.mjs';
import {runDocumentServerClientCallableClient} from '../tools/package6-document-server-client-callable-client.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
const file=new URL('./package6-document-intake-runtime-server-session.test.mjs',import.meta.url),raw=fs.readFileSync(file,'utf8');
assert.equal(createHash('sha256').update(raw).digest('hex'),'69e37d1f3804db985a079266eb602eb5a24c96d6166ff3e65a5e2dd7245183ff');
let prefix=raw.split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
prefix=prefix.replace("const {setup:prepare}=await import(url(composite));",`composite=once(composite,'return{x,contract,server,events,apps,calls:', 'return{x,contract,server,events,apps,sdk,calls:');const {setup:prepare}=await import(url(composite));`);
const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {prepare};').toString('base64'));

function connect(server,{startedAtMs=Date.now(),sendError=false,holdAck=false,holdFinalAck=false}={}){
  const nonce='a'.repeat(32),processId=4312,timers=new Map(),sends=[],acknowledgements=[],other=()=>{};let timerId=0,allowed=true;
  const contract=createDocumentServerClientIntakeFixture({startedAtMs});
  class Channel extends EventEmitter{
    connected=true;pid=processId;
    send(encoded,callback){
      sends.push({side:this===parent?'parent':'client',encoded});
      if(this===parent&&sendError){callback(Error('private injected error'));return false;}
      if(this===parent&&holdAck){acknowledgements.push(callback);return false;}
      if(this===parent&&holdFinalAck&&JSON.parse(encoded).sequence===8){acknowledgements.push(callback);queueMicrotask(()=>this.peer.emit('message',encoded));return false;}
      callback(null);queueMicrotask(()=>this.peer.emit('message',encoded));return false;
    }
    disconnect(){queueMicrotask(()=>{this.connected=false;this.peer.connected=false;this.emit('disconnect');this.peer.emit('disconnect');});}
  }
  const parent=new Channel(),child=new Channel();parent.peer=child;child.peer=parent;parent.on('message',other);
  const ports={nonce,startedAtMs,now:()=>startedAtMs+1,setTimer(fn,ms){const id=++timerId;timers.set(id,{fn,ms});return id;},clearTimer:id=>timers.delete(id)};
  const api=createDocumentIntakeClientSession({...ports,channel:parent,server,processId,assertOwnedProcess:x=>allowed&&
    x.nonce===nonce&&x.processId===processId&&x.startedAtMs===startedAtMs});
  const client=createDocumentServerClientWorkerIpc({...ports,channel:child});let sequence=0;
  async function take(caseId){const reply=await client.request(JSON.stringify({version:1,type:'TAKE_SERVER_RECEIPT',nonce,sequence:++sequence,caseId}));return JSON.parse(reply).receipt;}
  function final(change={}){return Buffer.from(JSON.stringify({version:1,type:'P6_DOCUMENT_CLIENT_FINAL',nonce,processId,startedAtMs,
    state:'COMPLETED_SOURCE_CONTRACT',phase:null,pairedReceipts:8,driverAttempted:8,driverMatched:8,
    appDisposed:true,ipcClosed:true,networkRestored:true,closureFailures:[],nativeQualified:false,executionReady:false,
    ownershipCredit:false,cleanupReady:false,transportShutdownProven:false,processShutdownProven:false,...change})+'\n');}
  return{api,client,parent,child,other,timers,sends,acknowledgements,take,final,contract,setAllowed:x=>{allowed=x;},
    async finish(){await api.settle();await client.close();api.pushOutput(final());api.finishOutput();}};
}
function fakeServer({read=async()=>{},validate=async()=>({scope:'INJECTED_SERVER'})}={}){
  const contract=createDocumentServerClientIntakeFixture({startedAtMs:1000000});let reads=0,closed=0;
  return{contract,counts:()=>({reads,closed}),server:{async takeServerReceipt(caseId){
    const index=reads++;await read();return{caseId,route:contract.cases[index].route,responseBytes:120,
      statusCode:index===6?504:[3,4,7].includes(index)?403:200,nativeQualified:false};},validate,async close(){closed++;}}};
}
async function eight(x){for(const row of x.contract.cases)await x.take(row.id);await x.finish();}

test('actual eight-case server and client join through exact IPC receipts and bounded final report before owned model closure',async()=>{
  const s=await prepare(),x=connect(s.server,{startedAtMs:s.contract.manifest.startedAtMs});
  const driver=await runDocumentServerClientCallableClient({sdk:s.sdk,contract:s.contract,takeServerReceipt:x.take,assertScope:()=>true,now:Date.now});
  assert.equal(driver.matched,8);await x.finish();const result=await x.api.validate();
  assert.equal(result.pairedReceipts,8);assert.equal(result.server.serverReceipts,8);assert.equal(result.client.sourceContractComplete,true);
  assert.equal(s.x.lines.length,5);assert.equal(s.x.events.filter(x=>x==='model-rollback-request').length,2);
  await x.api.close();assert.deepEqual(x.parent.listeners('message'),[x.other]);assert.equal(x.timers.size,0);
  assert.equal(s.x.descriptorCloses(),1);assert.equal(x.sends.length,16);assert.equal(x.api.diagnostic().processShutdownProven,false);
});
test('lost reply acknowledgement and post-read ownership loss never cause resend or accepted final output',async()=>{
  const f=fakeServer(),x=connect(f.server,{startedAtMs:1000000,sendError:true}),p=assert.rejects(x.take(x.contract.cases[0].id));
  await Promise.resolve();await assert.rejects(x.api.settle());for(const {fn}of [...x.timers.values()])fn();await p;
  assert.equal(x.sends.filter(x=>x.side==='parent').length,1);assert.equal(f.counts().reads,1);assert.throws(()=>x.api.pushOutput(x.final()));
  await x.client.close().catch(()=>{});await assert.rejects(x.api.close());assert.equal(f.counts().closed,1);
  let y;const g=fakeServer({read:async()=>{y.setAllowed(false);}});y=connect(g.server,{startedAtMs:1000000});
  const q=assert.rejects(y.take(y.contract.cases[0].id));await Promise.resolve();await assert.rejects(y.api.settle());
  for(const {fn}of [...y.timers.values()])fn();await q;assert.equal(y.sends.filter(x=>x.side==='parent').length,0);
  await y.client.close().catch(()=>{});await assert.rejects(y.api.close());
});
test('wrong nonce partial final output and duplicate requests cannot qualify a completed server',async()=>{
  const a=fakeServer(),x=connect(a.server,{startedAtMs:1000000});
  x.parent.emit('message',JSON.stringify({version:1,type:'TAKE_SERVER_RECEIPT',nonce:'b'.repeat(32),sequence:1,caseId:x.contract.cases[0].id}));
  await assert.rejects(x.api.settle());assert.equal(a.counts().reads,0);await x.client.close();await assert.rejects(x.api.close());
  const b=fakeServer(),y=connect(b.server,{startedAtMs:1000000});for(const row of y.contract.cases)await y.take(row.id);
  await y.api.settle();await y.client.close();y.api.pushOutput(y.final().subarray(0,20));assert.throws(y.api.finishOutput);
  await assert.rejects(y.api.validate());await assert.rejects(y.api.close());
  let release;const gate=new Promise(resolve=>{release=resolve;});const c=fakeServer({read:()=>gate}),z=connect(c.server,{startedAtMs:1000000});
  const request=JSON.stringify({version:1,type:'TAKE_SERVER_RECEIPT',nonce:'a'.repeat(32),sequence:1,caseId:z.contract.cases[0].id});
  z.parent.emit('message',request);z.parent.emit('message',request);assert.throws(z.api.close);release();await assert.rejects(z.api.settle());
  assert.equal(c.counts().reads,1);assert.equal(z.sends.length,0);await z.client.close();await assert.rejects(z.api.close());
});
test('overlapping validation cannot release another pending operation or permit server closure',async()=>{
  let release,began;const gate=new Promise(resolve=>{release=resolve;}),start=new Promise(resolve=>{began=resolve;});
  const f=fakeServer({validate:async()=>{began();await gate;return{};}}),x=connect(f.server,{startedAtMs:1000000});await eight(x);
  const pending=assert.rejects(x.api.validate());await start;await assert.rejects(x.api.validate());
  assert.equal(x.api.diagnostic().validating,true);assert.throws(x.api.close);assert.equal(f.counts().closed,0);
  release();await pending;await assert.rejects(x.api.close());assert.equal(f.counts().closed,1);
});
test('timeout retains an unacknowledged send until its late callback and never retries or fabricates closure',async()=>{
  const f=fakeServer(),x=connect(f.server,{startedAtMs:1000000,holdAck:true});
  const request=assert.rejects(x.take(x.contract.cases[0].id));
  // Three bounded microtasks deliver the synthetic request/read to send().
  await Promise.resolve();await Promise.resolve();await Promise.resolve();
  assert.equal(x.acknowledgements.length,1);assert.equal(x.api.diagnostic().outstandingCallbacks,1);
  for(const {fn}of [...x.timers.values()])fn();await request;await assert.rejects(x.api.settle());await x.client.close();
  assert.throws(x.api.close);assert.equal(f.counts().closed,0);assert.equal(x.sends.length,2);
  x.acknowledgements[0](null);assert.equal(x.api.diagnostic().outstandingCallbacks,0);
  await assert.rejects(x.api.close());assert.equal(f.counts().closed,1);assert.equal(x.sends.length,2);
  assert.equal(x.api.diagnostic().unsafe,true);assert.equal(x.api.diagnostic().processShutdownProven,false);
});
test('final reply can reach and disconnect the client before its parent send acknowledgement without losing ownership',async()=>{
  const f=fakeServer(),x=connect(f.server,{startedAtMs:1000000,holdFinalAck:true});
  for(const row of x.contract.cases)await x.take(row.id);await x.client.close();
  x.api.pushOutput(x.final());assert.equal(x.api.diagnostic().unsafe,false);
  assert.equal(x.api.diagnostic().outstandingCallbacks,1);assert.equal(x.api.diagnostic().sent,7);
  // The supervisor's EOF handler must await this retained send before finishing.
  x.acknowledgements[0](null);await x.api.settle();x.api.finishOutput();await x.api.validate();await x.api.close();
  assert.equal(x.api.diagnostic().sent,8);assert.equal(x.api.diagnostic().sendAttempts,8);
  assert.equal(f.counts().closed,1);assert.equal(x.api.diagnostic().processShutdownProven,false);
});
