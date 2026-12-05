import test from 'node:test';
import assert from 'node:assert/strict';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
for(const change of ['disabled','expired','revoked','unchanged']) test(`own-signoff view release checks ${change} account`,async()=>{
 const x=completionCurrentFixture();await x.prepare();
 const before=x.writes(),snapshot=structuredClone([...x.model.docs]);
 const request={auth:x.f.auth(x.f.author),data:{projectId:x.f.project,revisionId:x.f.revisionId,slotId:'supervisor'}};
 x.onSettled(()=>{const user=x.f.auths.get(x.f.author);if(change==='disabled')user.disabled=true;if(change==='revoked')user.tokensValidAfterTime=new Date(1001000).toISOString();});
 // Expiry is tested with a service clock, not mutation of copied request.auth.
 if(change==='expired'){
   const {createDailySafetySignoffViewService}=await import('../functions/daily-safety-signoff-view-service.js');
   let clock=1000;x.onSettled(()=>clock=2000);
   const service=createDailySafetySignoffViewService({db:x.options.db,authApi:x.options.authApi,now:()=>clock,readActivationMode:x.options.readActivationMode,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),canUseLegacyFieldForm:x.options.canUseLegacyFieldForm});
   await assert.rejects(service.getMySignoff(request),{code:'permission-denied'});
 } else if(change==='unchanged') assert.equal((await x.service.getMySignoff(request)).status,'ready-for-signoff');
 else await assert.rejects(x.service.getMySignoff(request),{code:'permission-denied'});
 assert.equal(x.writes(),before);assert.deepEqual([...x.model.docs],snapshot);
});
