// Generated candidate evaluated only with injected ports/entry/streams/timers.
// No actual wrapper invocation, Node hooks, SDK, process IPC or stdout use.
import test from 'node:test';
import assert from 'node:assert/strict';
import {types} from 'node:util';
import {EventEmitter} from 'node:events';
import {createHash} from 'node:crypto';
import {prepareDocumentServerClientNativeWrapperSource} from '../tools/package6-document-server-client-native-wrapper-source.mjs';
import {createDocumentServerClientFinalDecoder} from '../tools/package6-document-server-client-final-report.mjs';
const nonce='b'.repeat(32),startedAtMs=1800000000000,expectedParentProcessId=111,processId=222;
const prepared=prepareDocumentServerClientNativeWrapperSource({nonce,startedAtMs,expectedParentProcessId});
const body=prepared.files['client-native-wrapper.mjs'];
const begin=body.indexOf('const makeRunner='),end=body.indexOf('\nconst native=',begin);
const factory=new Function(body.slice(begin,end)+'\nreturn makeRunner;')();
const report=(failed=false)=>({version:1,type:'P6_DOCUMENT_CLIENT_FINAL',nonce,processId,startedAtMs,
  state:failed?'FAILED':'COMPLETED_SOURCE_CONTRACT',phase:failed?'WORKER':null,pairedReceipts:failed?0:8,driverAttempted:failed?0:8,driverMatched:failed?0:8,
  appDisposed:!failed,ipcClosed:true,networkRestored:true,closureFailures:[],nativeQualified:false,executionReady:false,ownershipCredit:false,
  cleanupReady:false,transportShutdownProven:false,processShutdownProven:false});
function setup(options={}){
  const stream=new EventEmitter(),p=new EventEmitter(),timers=new Map(),writes=[],events=[];let tick=0,entryInput,callback;
  Object.assign(p,{pid:processId,ppid:expectedParentProcessId,env:{},connected:true,send(){throw Error('fake entry must not send');},disconnect(){p.connected=false;}});
  stream.fd=1;stream.write=(encoded,encoding,cb)=>{writes.push({encoded,encoding});callback=cb;
    if(options.write)return options.write({encoded,encoding,cb,stream});queueMicrotask(()=>cb());return true;};
  const native={process:p,global:{},stdout(){events.push('stdout');return stream;},now:()=>startedAtMs,
    setTimer(fn,ms){const id=++tick;timers.set(id,{fn,ms});return id;},clearTimer:id=>timers.delete(id),microtask:queueMicrotask,
    registerHooks(){throw Error('native hooks prohibited');},importModule(){throw Error('SDK prohibited');},ports:{sentinel:'supplied native binding placeholder'}};
  const entry=async input=>{entryInput=input;events.push('entry');
    assert.equal(input.ports,native.ports);assert.equal(input.channel,p);assert.equal(input.global,native.global);assert.equal(input.env,p.env);
    assert.equal(input.assertOwnedProcess({nonce,startedAtMs,processId}),true);
    if(options.entry)return options.entry(input,p);
    p.connected=false;const row=report();const encoded=JSON.stringify(row)+'\n';
    const ack=await input.writeResult(encoded);assert.deepEqual(ack,{written:true,bytes:Buffer.byteLength(encoded)});return row;
  };
  const runner=factory(native,{nonce,startedAtMs,expectedParentProcessId},entry,createDocumentServerClientFinalDecoder,types.isProxy);
  const input={expectedProcessId:processId,assertOwnedProcess(a){events.push('owner');assert.deepEqual(a,{nonce,startedAtMs,processId,parentProcessId:expectedParentProcessId});return true;}};
  return {runner,input,p,native,stream,writes,events,timers,callback:()=>callback,entryInput:()=>entryInput};
}
const flush=async()=>{for(let i=0;i<8;i++)await Promise.resolve();};
test('source composes existing files and binds native ports without auto invocation',()=>{
  assert.equal(Object.keys(prepared.files).length,3);assert.match(body,/import dnsPromises from 'node:dns\/promises'/);
  assert.match(body,/stdout:\(\)=>process.stdout/);assert.match(body,/channel:p/);
  assert.equal(prepared.manifest.acknowledgement,'SUBMITTED_UTF8_CHUNK_CALLBACK_ONLY_NOT_NATIVE_BYTE_COUNT_OR_EOF');
  assert.equal(prepared.manifest.ownershipCredit,false);assert.equal(prepared.manifest.processShutdownProven,false);
  for(const row of prepared.manifest.generatedFiles){assert.equal(Buffer.byteLength(prepared.files[row.name]),row.bytes);assert.equal(createHash('sha256').update(prepared.files[row.name]).digest('hex'),row.sha256);}
  assert.throws(()=>prepareDocumentServerClientNativeWrapperSource({nonce,startedAtMs,expectedParentProcessId:0}));
});
test('one full submitted stdout chunk after disconnect, false backpressure does not resend',async()=>{
  const s=setup({write:({cb})=>{queueMicrotask(()=>cb(null));return false;}}),result=await s.runner.run(s.input);
  assert.deepEqual(result,report());assert.equal(s.writes.length,1);assert.equal(s.writes[0].encoding,'utf8');
  assert.equal(s.stream.listenerCount('error'),0);assert.equal(s.timers.size,0);assert.equal(s.events[0],'owner');
  assert.equal(s.runner.diagnostic().writeAcknowledged,true);assert.equal(s.runner.diagnostic().transportShutdownProven,false);
  await assert.rejects(s.runner.run(s.input),/ALREADY_INVOKED/);assert.equal(s.writes.length,1);
});
test('wrong owner, parent, process, stale start or ambient options prevent entry and stdout access',async()=>{
  for(const change of [s=>s.input.assertOwnedProcess=()=>false,s=>s.p.ppid++,s=>s.input.expectedProcessId++,s=>s.native.now=()=>startedAtMs+240000,
    s=>s.p.env.NODE_OPTIONS='--inspect',s=>s.p.env.NODE_USE_ENV_PROXY='1',s=>s.p.connected=false]){
    const s=setup();change(s);await assert.rejects(s.runner.run(s.input));assert.equal(s.events.includes('entry'),false);assert.equal(s.events.includes('stdout'),false);assert.equal(s.writes.length,0);
  }
});
test('callback error, partial-style ack, invalid return, throw and duplicate ack fail without resend',async()=>{
  const failures=[({cb})=>{cb(Error('write failed'));return true;},({cb})=>{cb(null,10);return true;},({cb})=>{cb({written:true,bytes:10});return true;},
    ({cb})=>{cb();return 10;},()=>{throw Error('write throw');},({cb})=>{cb();cb();return true;},({cb,stream})=>{stream.emit('error',Error('stream failure'));cb();return true;}];
  for(const write of failures){const s=setup({write});await assert.rejects(s.runner.run(s.input));assert.equal(s.writes.length,1);assert.equal(s.runner.diagnostic().unsafe,true);assert.equal(s.stream.listenerCount('error'),0);}
});
test('missing callback is bounded; late callback and whole-run timeout remain unsafe',async()=>{
  const s=setup({write:()=>true}),pending=s.runner.run(s.input);await flush();
  const timeout=[...s.timers.values()].find(t=>t.ms===15000);assert.ok(timeout);timeout.fn();await assert.rejects(pending);
  s.callback()();assert.equal(s.runner.diagnostic().unsafe,true);assert.equal(s.writes.length,1);
  const t=setup({entry:()=>new Promise(()=>{})}),hung=t.runner.run(t.input);await flush();
  const bound=[...t.timers.values()].find(v=>v.ms===240000);assert.ok(bound);bound.fn();await assert.rejects(hung);assert.equal(t.writes.length,0);
});
test('duplicate after settled writer only poisons diagnostics and cannot retract existing bytes',async()=>{
  const s=setup();await s.runner.run(s.input);assert.equal(s.runner.diagnostic().unsafe,false);
  s.callback()();assert.equal(s.runner.diagnostic().unsafe,true);assert.equal(s.runner.diagnostic().callbacks,2);
  assert.equal(s.runner.diagnostic().writeAcknowledged,true);assert.equal(s.writes.length,1);
  assert.equal(s.runner.diagnostic().processShutdownProven,false);
});
test('failed existing entry report is preserved once; invalid report, pre-disconnect and extra writes fail',async()=>{
  const primary=Error('primary entry failure');
  const failed=setup({entry:async(input,p)=>{p.connected=false;await input.writeResult(JSON.stringify(report(true))+'\n');throw primary;}});
  await assert.rejects(failed.runner.run(failed.input),error=>error.cause===primary);assert.equal(failed.writes.length,1);
  for(const mode of ['bad','connected','extra']){
    const s=setup({entry:async(input,p)=>{if(mode!=='connected')p.connected=false;
      await input.writeResult(mode==='bad'?'{}\n':JSON.stringify(report())+'\n');
      if(mode==='extra')await input.writeResult(JSON.stringify(report())+'\n');return report();}});
    await assert.rejects(s.runner.run(s.input));assert.equal(s.writes.length,mode==='extra'?1:0);
  }
});
