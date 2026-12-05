import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionRecoveryService:create}=require('../functions/daily-safety-revision-recovery-service');
const {createDailySafetyRevisionRecoveryCallableCandidate:callables}=require('../functions/daily-safety-revision-recovery-callable-candidate');
const {createLinkedFieldTimestampProviders}=require('../functions/linked-field-submission-production-binding');
const denied={code:'permission-denied',message:'Daily safety revision recovery is unavailable.'};
async function fixture(actor){
  const f=completionCurrentFixture(),uid=actor==='admin'?f.f.admin:f.f.author;
  const receipt=await f.service.createRevision({auth:f.f.auth(uid),data:structuredClone(f.f.request)});
  const {changes,...descriptor}=f.f.request;
  const {readTimestamp}=createLinkedFieldTimestampProviders(f.options);
  const options={db:f.options.db,authApi:f.options.authApi,now:f.options.now,readActivationMode:f.options.readActivationMode,readTimestamp,canUseLegacyFieldForm:f.options.canUseLegacyFieldForm};
  return {...f,uid,receipt,providerOptions:f.options,options,request:()=>({auth:f.f.auth(uid),data:{...descriptor}}),recover:r=>create(options).recoverMyDailySafetyRevision(r)};
}
test('fresh authoring recovery confirms exact existing receipt with one read-only transaction and no content disclosure',async()=>{
  const f=await fixture(),before=structuredClone([...f.model.docs]);let transactions=0;
  const db=f.options.db;f.options.db={doc:p=>db.doc(p),runTransaction:(fn,o)=>{transactions++;assert.equal(o.maxAttempts,3);return db.runTransaction(tx=>fn({get:ref=>tx.get(ref)}),o);}};
  const receipt=await f.recover(f.request());assert.deepEqual(receipt,f.receipt);assert.equal(transactions,1);
  assert.deepEqual(Object.keys(receipt).sort(),['correlationId','revisionId','status']);assert.equal(f.writes(),3);assert.deepEqual([...f.model.docs],before);
});
test('wrong actor, project, parent, key, fingerprint, correlation and body authority fail uniformly without writes',async()=>{
  const mutations=[(f,r)=>{r.auth=f.f.auth(f.f.admin);},(_f,r)=>{r.data.projectId='different-project';},(_f,r)=>{r.data.parentId='different-parent';},
    (_f,r)=>{r.data.expectedParentFingerprint='0'.repeat(64);},(_f,r)=>{r.data.idempotencyKey='different-operation-key';},
    (_f,r)=>{r.data.correlationId='different-correlation-key';},(_f,r)=>{r.data.actorUid='supplied-actor';},(_f,r)=>{r.data.changes={notes:'guessed'};}];
  for(const mutate of mutations){const f=await fixture(),r=f.request();mutate(f,r);const before=structuredClone([...f.model.docs]);
    await assert.rejects(f.recover(r),denied);assert.equal(f.writes(),3);assert.deepEqual([...f.model.docs],before);}
});
test('missing or corrupt operation, audit, revision, original and shared timestamp cannot fabricate a recovery receipt',async()=>{
  const mutations=[f=>f.model.docs.delete(f.f.groups[0][1]),f=>{f.model.docs.get(f.f.groups[0][1]).result.revisionId='r_'+'0'.repeat(64);},
    f=>{f.model.docs.get(f.f.groups[0][1]).requestFingerprint='0'.repeat(64);},f=>{f.model.docs.get(f.f.groups[0][2]).actorHash='0'.repeat(64);},
    f=>{f.model.docs.get(f.f.groups[0][0]).createdBy=f.f.admin;},f=>{f.model.docs.get(f.f.groups[0][0]).documentData.notes='tampered';},
    f=>{f.model.docs.get(f.f.groups[0][2]).createdAt.seconds++;},f=>{f.model.docs.get(f.f.parentPath).documentData.notes='original changed';}];
  for(const mutate of mutations){const f=await fixture();mutate(f);const before=structuredClone([...f.model.docs]);
    await assert.rejects(f.recover(f.request()),denied);assert.equal(f.writes(),3);assert.deepEqual([...f.model.docs],before);}
});
test('current author role, project membership, revocation, expiry and privileged fresh MFA are rechecked',async()=>{
  for(const mutate of [f=>{f.f.auths.get(f.uid).disabled=true;},f=>{f.f.auths.get(f.uid).tokensValidAfterTime=new Date(999000).toISOString();},
    f=>{f.model.docs.get('projects/'+f.f.project).foremanUids=[];},f=>{f.model.docs.get('users/'+f.uid).role='employee';},(_f,r)=>{r.auth.token.exp=999;}]){
    const f=await fixture(),r=f.request();mutate(f,r);await assert.rejects(f.recover(r),denied);assert.equal(f.writes(),3);}
  const f=await fixture('admin');assert.deepEqual(await f.recover(f.request()),f.receipt);
  const r=f.request();delete r.auth.token.firebase;await assert.rejects(f.recover(r),denied);assert.equal(f.writes(),3);
});
test('activation or current Auth withdrawn after read settlement suppresses the receipt',async()=>{
  for(const change of ['activation','auth']){const f=await fixture(),before=structuredClone([...f.model.docs]);
    f.onSettled(()=>{if(change==='activation')f.setMode('disabled');else f.f.auths.get(f.uid).disabled=true;});
    await assert.rejects(f.recover(f.request()),denied);assert.deepEqual([...f.model.docs],before);assert.equal(f.writes(),3);}
});
test('inactive callable never reads body/backend and active exact route uses trusted timestamp binding',async()=>{
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  let touches=0;const trap=new Proxy({},{get(){touches++;throw Error('private backend detail');}});
  const f=await fixture();let mode='disabled';
  const off=callables({...f.providerOptions,db:trap,authApi:trap,Timestamp:()=>{},FieldValue:()=>{},onCall:(_o,fn)=>fn,HttpsError,
    readActivationMode:()=>mode,serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  assert.deepEqual(Object.keys(off),['recoverMyDailySafetyRevisionV1']);
  await assert.rejects(off.recoverMyDailySafetyRevisionV1({get data(){touches++;throw Error('private body detail');}}),e=>!e.message.includes('private'));
  assert.equal(touches,0);mode='enabled';await assert.rejects(off.recoverMyDailySafetyRevisionV1({auth:null}),e=>e.code==='unauthenticated');assert.equal(touches,0);
  const before=structuredClone([...f.model.docs]),routes=callables(f.providerOptions);
  assert.deepEqual(await routes.recoverMyDailySafetyRevisionV1(f.request()),f.receipt);
  assert.deepEqual([...f.model.docs],before);assert.equal(f.writes(),3);
});
