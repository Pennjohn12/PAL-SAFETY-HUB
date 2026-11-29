import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentJourneyNativeLifecycle} from '../tools/package6-document-journey-native-lifecycle.mjs';
function setup(overrides={}){
 const calls=[],backend={},native={},receipts={admitBackend:{admitted:true},closeNative:{closed:true},verifyNativeStopped:{stopped:true,drained:true},closeBackend:{closed:true},proveStopped:{stopped:true}};
 const names=['verifySources','startBackend','admitBackend','startNative','runFlow','recheckBackend','closeNative','verifyNativeStopped','closeBackend','proveStopped'];
 const ports=Object.fromEntries(names.map(name=>[name,async(...args)=>{calls.push(name);if(overrides[name])return overrides[name](...args);if(name==='startBackend')return backend;if(name==='startNative')return native;if(name==='runFlow')return 'flow-validated-once';return receipts[name];}]));
 return {calls,ports,owner:createDocumentJourneyNativeLifecycle(ports)};
}
test('direct native lifecycle rechecks live backend then closes native IO before backend; no second validation',async()=>{
 const f=setup(),r=await f.owner.run();assert.equal(r.ok,true);assert.equal(r.result,'flow-validated-once');assert.equal(r.jobStopRequired,false);assert.equal(r.nativeQualified,false);
 assert.deepEqual(f.calls,['verifySources','startBackend','admitBackend','startNative','runFlow','recheckBackend','closeNative','verifyNativeStopped','closeBackend','proveStopped']);
});
test('source failure starts nothing and retains exact primary',async()=>{
 const error=Error('source'),f=setup({verifySources(){throw error;}}),r=await f.owner.run();assert.equal(r.primary.error,error);assert.equal(r.jobStopRequired,false);assert.deepEqual(f.calls,['verifySources']);
});
test('unadmitted or uncertain backend is never independently dismantled',async()=>{
 for(const name of ['startBackend','admitBackend']){const f=setup({[name](){throw Error(name);}}),r=await f.owner.run();assert.equal(r.jobStopRequired,true);assert.ok(!f.calls.includes('closeBackend'));assert.ok(!f.calls.includes('startNative'));}
});
test('flow failure preserves primary through uncertain native closure; never closes backend',async()=>{
 const first=Error('flow'),second=Error('close'),f=setup({runFlow(){throw first;},closeNative(){throw second;}}),r=await f.owner.run();assert.equal(r.primary.error,first);assert.equal(r.failures[1].error,second);assert.equal(r.jobStopRequired,true);assert.ok(!f.calls.includes('closeBackend'));assert.ok(!f.calls.includes('verifyNativeStopped'));assert.equal(f.calls.filter(n=>n==='runFlow').length,1);
});
test('partial native start gets exactly one safe close attempt; failed drain requires Job stop',async()=>{
 const f=setup({startNative(){throw Error('partial');},verifyNativeStopped(){return {stopped:true,drained:false};}}),r=await f.owner.run();assert.equal(r.primary.stage,'startNative');assert.equal(r.jobStopRequired,true);assert.equal(f.calls.filter(n=>n==='closeNative').length,1);assert.ok(!f.calls.includes('closeBackend'));
});
test('flow failure may close backend only after verified native quiescence',async()=>{
 const f=setup({runFlow(){throw Error('flow');}}),r=await f.owner.run();assert.equal(r.ok,false);assert.equal(r.jobStopRequired,false);assert.ok(f.calls.indexOf('verifyNativeStopped')<f.calls.indexOf('closeBackend'));
});
test('backend close/proof failures preserve uncertainty and do not retry',async()=>{
 for(const name of ['closeBackend','proveStopped']){const f=setup({[name](){throw Error(name);}}),r=await f.owner.run();assert.equal(r.jobStopRequired,true);assert.equal(r.primary.stage,name);assert.equal(f.calls.filter(n=>n===name).length,1);}
});
test('reentry while native pending poisons owner without early teardown',async()=>{
 let release;const gate=new Promise(r=>release=r),f=setup({runFlow:()=>gate}),active=f.owner.run();while(!f.calls.includes('runFlow'))await Promise.resolve();await assert.rejects(f.owner.run());assert.ok(!f.calls.includes('closeNative'));release();const r=await active;assert.equal(r.primary.stage,'ONE_USE');assert.equal(r.ok,false);assert.ok(!f.calls.includes('recheckBackend'));assert.equal(r.jobStopRequired,false);
});
test('bad closure receipts/accessors cannot grant completion or trigger backend teardown',async()=>{
 let touched=0;for(const receipt of [{closed:false},{get closed(){touched++;return true;}},new Proxy({closed:true},{getOwnPropertyDescriptor(){touched++;throw Error('trap');}})]){const f=setup({closeNative:()=>receipt}),r=await f.owner.run();assert.equal(r.ok,false);assert.equal(r.jobStopRequired,true);assert.ok(!f.calls.includes('closeBackend'));}assert.equal(touched,0);
});

