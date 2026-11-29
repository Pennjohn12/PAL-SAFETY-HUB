import test from 'node:test';
import assert from 'node:assert/strict';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
import {createDailySafetyCompletionProductionBinding} from '../functions/daily-safety-completion-production-binding.js';
// Actual current services and injected provider settlement only; no SDK/network.
for(const method of ['finalizeRevision','assignRevisionAttendee','signRevision'])
for(const reconcile of [false,true])
for(const change of ['disabled','revoked','expired','activation-during-auth','auth-unavailable','unchanged'])
test(`${method} ${reconcile?'reconcile':'write'} checks ${change} after settlement`,async()=>{
 const x=completionCurrentFixture();
 if(method==='finalizeRevision')await x.prepare();
 else await x.service.createRevision({auth:x.f.auth(x.f.author),data:x.f.request});
 const fingerprint=x.model.docs.get(x.f.groups[0][0]).signoffRequirement.revisionFingerprint;
 const uid=method==='assignRevisionAttendee'?x.f.admin:x.f.author;
 const request=method==='finalizeRevision'?x.request():{auth:x.f.auth(uid),data:{
   ...(method==='assignRevisionAttendee'?x.f.assignment:x.f.supervisor),expectedRevisionFingerprint:fingerprint}};
 if(reconcile)await x.service[method](request);
 const target=reconcile?({finalizeRevision:'reconcileRevisionCompletion',assignRevisionAttendee:'reconcileRevisionAttendeeAssignment',signRevision:'reconcileRevisionSignature'})[method]:method;
 let clock=1000,settled=false,withdrawn=false;
 const {db,authApi,Timestamp,FieldValue,readActivationMode,canUseLegacyFieldForm}=x.options;
 const service=createDailySafetyCompletionProductionBinding({db,authApi:{getUser:async uid=>{
   const user=await authApi.getUser(uid);
   if(settled&&change==='auth-unavailable')throw Error('Synthetic Auth unavailable');
   if(settled&&change==='activation-during-auth')withdrawn=true;
   return user;
 }},Timestamp,FieldValue,now:()=>clock,readActivationMode:()=>withdrawn?'disabled':readActivationMode(),canUseLegacyFieldForm});
 const before=x.writes();
 x.onSettled(()=>{settled=true;const user=x.f.auths.get(uid);if(change==='disabled')user.disabled=true;
   if(change==='revoked')user.tokensValidAfterTime=new Date(1001000).toISOString();if(change==='expired')clock=1201;});
 if(change==='unchanged')assert.ok(await service[target](request));
 else await assert.rejects(service[target](request),{code:'permission-denied'});
 assert.equal(x.writes()-before,reconcile?0:method==='assignRevisionAttendee'?5:3,'preserve committed receipts without resending');
});
