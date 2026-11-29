import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyCompletedOwnViewService:create}=require('../functions/daily-safety-completed-own-view-service');
const {createDailySafetyCompletedOwnViewCallableCandidate:callable}=require('../functions/daily-safety-completed-own-view-callable-candidate');
const {createLinkedFieldTimestampProviders}=require('../functions/linked-field-submission-production-binding');
async function prepared(complete=true){const f=completionCurrentFixture();await f.prepare();let receipt;
  if(complete)receipt=await f.service.finalizeRevision(f.request());
  const {db,authApi,now,readActivationMode,canUseLegacyFieldForm,Timestamp,FieldValue}=f.options;
  const options={db,authApi,now,readActivationMode,canUseLegacyFieldForm,...createLinkedFieldTimestampProviders({Timestamp,FieldValue})};
  delete options.serverTimestamp;
  return {...f,receipt,ports:options,request:()=>{const r=f.request();return {...r,data:{...r.data,slotId:'supervisor'}};}};
}
const denied={code:'permission-denied'};
test('completed own view composes one read-only transaction, preserves originals and returns unsigned minimal content',async()=>{
  const f=await prepared(),before=structuredClone([...f.model.docs]);let transactions=0;
  const db={...f.ports.db,runTransaction:(fn,settings)=>{transactions++;assert.deepEqual(settings,{maxAttempts:3});return f.ports.db.runTransaction(tx=>fn({get:tx.get}),settings);}};
  const out=await create({...f.ports,db}).getMyCompletedDailySafetyRevision(f.request());
  assert.equal(transactions,1);assert.equal(out.status,'completed-own-revision');assert.deepEqual(out.completion,f.receipt);
  assert.deepEqual(Object.keys(out),['status','projectId','revisionId','revisionFingerprint','slotId','formKey','documentData','completion']);
  assert.equal(out.documentData.supervisor_signature,'');assert.ok(out.documentData.signIns.every(s=>s.signature===''));
  assert.deepEqual([...f.model.docs],before);
});
test('missing completion, wrong actor and substituted descriptor deny without changing data',async()=>{
  const missing=await prepared(false);await assert.rejects(create(missing.ports).getMyCompletedDailySafetyRevision(missing.request()),denied);
  for(const mutate of [(f,r)=>{r.auth=f.f.auth(f.f.admin);},(_f,r)=>{r.data.slotId='attendee:0';},(_f,r)=>{r.data.expectedRevisionFingerprint='0'.repeat(64);},
    (_f,r)=>{r.data.idempotencyKey='other-completion-key';},(_f,r)=>{r.data.correlationId='other-correlation-id';},(_f,r)=>{r.data.projectId='other';},
    (_f,r)=>{r.data.actorUid='forged';}]){
    const f=await prepared(),r=f.request();mutate(f,r);const before=structuredClone([...f.model.docs]);
    await assert.rejects(create(f.ports).getMyCompletedDailySafetyRevision(r),denied);assert.deepEqual([...f.model.docs],before);
  }
});
test('revocation, expiry, membership withdrawal and corrupt completion evidence deny',async()=>{
  for(const mutate of [(f,r)=>{r.auth.token.exp=999;},f=>{f.f.auths.get(f.f.author).disabled=true;},
    f=>{f.model.docs.get('projects/'+f.f.project).foremanUids=[];},f=>{
      const row=[...f.model.docs.values()].find(r=>r.result?.status==='revision-completed');assert.ok(row);row.result.completionId='0'.repeat(64);
    }]){const f=await prepared(),r=f.request();mutate(f,r);const before=structuredClone([...f.model.docs]);
    await assert.rejects(create(f.ports).getMyCompletedDailySafetyRevision(r),denied);assert.deepEqual([...f.model.docs],before);}
});
test('activation or Auth withdrawal after outer settlement suppresses completed result',async()=>{
  for(const change of ['activation','auth']){const f=await prepared();f.onSettled(()=>{if(change==='activation')f.setMode('disabled');else f.f.auths.get(f.f.author).disabled=true;});
    await assert.rejects(create(f.ports).getMyCompletedDailySafetyRevision(f.request()),denied);}
});
test('inactive callable touches no request body/backend and active binding returns authorized result',async()=>{
  const f=await prepared();let touched=0;f.setMode('disabled');const trap=new Proxy({},{get(){touched++;throw Error('private');}});
  const routes=callable({...f.options,db:trap,authApi:trap});assert.deepEqual(Object.keys(routes),['getMyCompletedDailySafetyRevisionV1']);
  await assert.rejects(routes.getMyCompletedDailySafetyRevisionV1({get data(){touched++;throw Error('private');}}),e=>e.code==='failed-precondition'&&!e.message.includes('private'));
  assert.equal(touched,0);f.setMode('enabled');const out=await callable(f.options).getMyCompletedDailySafetyRevisionV1(f.request());
  assert.deepEqual(out.completion,f.receipt);assert.equal(out.status,'completed-own-revision');
});
