// NEW isolated clock owner cases. All time/scheduling ports are synchronous
// memory fakes; no real timer, SDK, hook, process or network invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createDocumentSessionClockOwner as create} from '../tools/package6-document-session-clock-source.mjs';
const denied={message:'P6_DOCUMENT_SESSION_CLOCK_DENIED'};
// Reuse only fixture declarations, not the existing suite or its source checks.
const fixtureText=fs.readFileSync(new URL('./package6-document-session-transport-association-source.test.mjs',import.meta.url),'utf8');
const fixtureSource=(fixtureText.slice(0,fixtureText.indexOf("test('"))+
 fixtureText.slice(fixtureText.indexOf('class Incoming'),fixtureText.indexOf("test('pinned retained"))+'\nexport {fixture};')
 .replace("'../tools/package6-document-session-transport-association-source.mjs'",JSON.stringify(new URL('../tools/package6-document-session-transport-association-source.mjs',import.meta.url).href));
const {fixture:transportFixture}=await import('data:text/javascript;base64,'+Buffer.from(fixtureSource).toString('base64'));
function fixture(){
 let n=0n,w=1000,wallReads=0,delivered,canceled=0,scheduled=0;
 const handle={},wallClock={now(){wallReads++;return w;}},monotonicClock={bigint(){return n;}};
 const timers={setTimeout(fn){scheduled++;delivered=fn;return handle;},clearTimeout(h){assert.equal(h,handle);canceled++;}};
 const owner=create({wallClock,monotonicClock,timers});
 return {owner,wallClock,monotonicClock,timers,handle,setN:v=>n=v,setW:v=>w=v,
  fire:()=>delivered(),get wallReads(){return wallReads;},get canceled(){return canceled;},get scheduled(){return scheduled;}};
}
test('construction inert; same monotonic epoch clock serves Auth and transport ports',()=>{
 const f=fixture();assert.equal(f.wallReads,0);assert.equal(f.scheduled,0);
 assert.equal(f.owner.now(),1000);f.setW(10);f.setN(2500000n);assert.equal(f.owner.now(),1002);assert.equal(f.wallReads,1);
 f.owner.close();assert.throws(()=>f.owner.now(),denied);assert.equal(f.owner.diagnostic().nativeQualified,false);
});
test('one owned timer reaches callback at deadline and returns no native handle',()=>{
 const f=fixture();let calls=0;const token=f.owner.schedule(()=>calls++,5);assert.notEqual(token,f.handle);
 f.setN(5000000n);f.fire();assert.equal(calls,1);f.owner.cancel(token);f.owner.close();assert.equal(f.canceled,1);
});
test('cancel before expiry does not publish a late callback',()=>{
 const f=fixture();let calls=0;const token=f.owner.schedule(()=>calls++,5);f.owner.cancel(token);f.setN(5000000n);f.fire();
 assert.equal(calls,0);assert.equal(f.owner.diagnostic().unsafe,true);assert.throws(()=>f.owner.close(),denied);
});
test('early callback remains failed and only owned cancellation is available',()=>{
 const f=fixture();let calls=0;const token=f.owner.schedule(()=>{calls++;assert.throws(()=>f.owner.now(),denied);},5);f.fire();assert.equal(calls,1);
 assert.throws(()=>f.owner.now(),denied);f.owner.cancel(token);assert.equal(f.canceled,1);assert.throws(()=>f.owner.close(),denied);
});
test('constructor input accessors and proxies never run',()=>{
 let calls=0;const input={get wallClock(){calls++;},monotonicClock:{},timers:{}};
 assert.throws(()=>create(input),denied);assert.throws(()=>create(new Proxy({}, {getPrototypeOf(){calls++;}})),denied);assert.equal(calls,0);
});
test('caught reentrant clock/close failure cannot let outer time read succeed',()=>{
 for(const action of ['now','close']){
  let owner;const wallClock={now(){try{owner[action]();}catch{}return 1000;}};
  owner=create({wallClock,monotonicClock:{bigint:()=>0n},timers:{setTimeout(){return {};},clearTimeout(){}}});
  assert.throws(()=>owner.now(),denied);assert.equal(owner.diagnostic().unsafe,true);
 }
});
test('failed close remains failed on repetition and callback cannot close itself',()=>{
 const f=fixture();f.owner.schedule(()=>{assert.throws(()=>f.owner.close(),denied);},1);f.setN(1000000n);f.fire();
 assert.throws(()=>f.owner.close(),denied);assert.throws(()=>f.owner.close(),denied);
});
test('pending close poisons success without silently releasing timer ownership',()=>{
 const f=fixture();const token=f.owner.schedule(()=>{},5);assert.throws(()=>f.owner.close(),denied);
 assert.equal(f.owner.diagnostic().active,true);f.owner.cancel(token);assert.throws(()=>f.owner.close(),denied);
});
test('foreign handle and second schedules never reach timer ports',()=>{
 const f=fixture();const token=f.owner.schedule(()=>{},5);assert.throws(()=>f.owner.schedule(()=>{},5),denied);
 assert.equal(f.scheduled,1);assert.throws(()=>f.owner.cancel({}),denied);assert.equal(f.canceled,0);f.owner.cancel(token);
});
test('clock regression, malformed values and overflow fail closed',()=>{
 const f=fixture();f.owner.now();f.setN(2n);f.owner.now();f.setN(1n);assert.throws(()=>f.owner.now(),denied);
 for(const value of [-1n,0,NaN]){const g=fixture();g.setN(value);assert.throws(()=>g.owner.now(),denied);}
 const g=fixture();g.setW(Number.MAX_SAFE_INTEGER);g.owner.now();g.setN(1000000n);assert.throws(()=>g.owner.now(),denied);
});
test('descriptor drift denies without invoking replacement clock or cancellation',()=>{
 const f=fixture();let evil=0;const token=f.owner.schedule(()=>{},5);f.timers.clearTimeout=()=>evil++;
 assert.throws(()=>f.owner.cancel(token),denied);assert.equal(evil,0);assert.equal(f.owner.diagnostic().active,true);
});
test('accessor capabilities and proxy owners are rejected without invocation',()=>{
 let calls=0;const bad={get now(){calls++;return ()=>0;}};
 assert.throws(()=>create({wallClock:bad,monotonicClock:{bigint:()=>0n},timers:{setTimeout(){},clearTimeout(){}}}),denied);assert.equal(calls,0);
 assert.throws(()=>create({wallClock:new Proxy({now:()=>0},{getOwnPropertyDescriptor(){calls++;}}),monotonicClock:{bigint:()=>0n},timers:{}}),denied);assert.equal(calls,0);
});
test('callback failure is sanitized and duplicate delivery cannot repeat effects',()=>{
 const f=fixture();let calls=0;f.owner.schedule(()=>{calls++;throw Error('private');},5);f.setN(5000000n);f.fire();f.fire();
 assert.equal(calls,1);assert.equal(f.owner.diagnostic().primary,'CALLBACK_FAILED');assert.throws(()=>f.owner.close(),denied);
});
test('synchronous scheduling and failed cancellation retain uncertain ownership',()=>{
 let calls=0;const o=create({wallClock:{now:()=>0},monotonicClock:{bigint:()=>0n},timers:{setTimeout(fn){fn();return {};},clearTimeout(){}}});
 assert.throws(()=>o.schedule(()=>calls++,1),denied);assert.equal(calls,0);assert.throws(()=>o.close(),denied);
 const f=fixture();f.timers.clearTimeout=()=>{throw Error('private');}; // change before capture via separate owner
 const g=create({wallClock:f.wallClock,monotonicClock:f.monotonicClock,timers:f.timers});const token=g.schedule(()=>{},1);
 assert.throws(()=>g.cancel(token),denied);assert.equal(g.diagnostic().active,true);assert.throws(()=>g.cancel(token),denied);
});
test('actual transport uses the same clock owner and releases its owned timer on normal closure',async()=>{
 const f=fixture();const t=transportFixture({alterClock:c=>Object.assign(c.ports,{now:f.owner.now,schedule:f.owner.schedule,cancel:f.owner.cancel})});
 const result=await t.run();t.gaxios(result);t.guard.observeFileReturn(['https://storage.googleapis.com/upload/synthetic?upload_id=private-session']);
 t.guard.close();f.owner.close();assert.equal(f.canceled,1);assert.equal(t.guard.diagnostic().modelBodyClosureMatched,true);
});
test('bad clock event reaches actual transport abort rather than stranding pending body',async()=>{
 const f=fixture();const t=transportFixture({bodyPending:true,alterClock:c=>Object.assign(c.ports,{now:f.owner.now,schedule:f.owner.schedule,cancel:f.owner.cancel})});
 await t.run();f.fire();assert.equal(t.guard.diagnostic().abortCalled,true);assert.equal(t.guard.diagnostic().unsafe,true);
 await new Promise(resolve=>queueMicrotask(resolve));
 assert.throws(()=>t.guard.close(),{message:'P6_DOCUMENT_SESSION_TRANSPORT_DENIED'});assert.throws(()=>f.owner.close(),denied);
});
test('fired timer cancellation cannot close reentrantly or hide a caught close failure',()=>{
 let owner,deliver,n=0n;
 owner=create({wallClock:{now:()=>1000},monotonicClock:{bigint:()=>n},timers:{
  setTimeout(fn){deliver=fn;return {};},clearTimeout(){assert.throws(()=>owner.close(),denied);}
 }});
 const token=owner.schedule(()=>{},1);n=1000000n;deliver();
 assert.throws(()=>owner.cancel(token),denied);assert.equal(owner.diagnostic().closed,false);
 assert.throws(()=>owner.close(),denied);assert.throws(()=>owner.close(),denied);
});
