import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {loadCurrentRecoverySource} from './security-emulator/current-recovery-r01-source-loader.mjs';
import {currentRecoveryFixture} from './security-emulator/current-recovery-r01-fixture.mjs';
import {exerciseDailyRevisionJourney} from './security-emulator/daily-revision-runtime-fixture.mjs';
import {canUseLegacyFieldForm} from '../assets/js/legacy-field-form-boundary.js';
const require=createRequire(import.meta.url);
const {createDailySafetySignoffRecoveryService:create}=require('../functions/daily-safety-signoff-recovery-service');
const {createDailySafetySignoffRecoveryCallableCandidate:createCallable}=require('../functions/daily-safety-signoff-recovery-callable-candidate');
const source=loadCurrentRecoverySource(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json',import.meta.url)));
const {createDailySafetyRevisionService}=require('../functions/daily-safety-revision-service');
const {createDailySafetyRevisionSignatureService}=require('../functions/daily-safety-revision-signature-v2-service');
const {createDailySafetyRevisionAssignmentService}=require('../functions/daily-safety-revision-assignment-service');
const {createDailySafetyRevisionCompletionService}=require('../functions/daily-safety-revision-completion-service');
async function completionFixture(){
  const model=fixture(),f=currentRecoveryFixture('revision-'+'c'.repeat(32),source);model.docs.clear();for(const [p,row]of f.seed)model.docs.set(p,structuredClone(row));
  let mode='enabled',writes=0,settled;
  const db={...model.options.db,runTransaction:(cb,settings)=>{let n=0;return model.options.db.runTransaction(tx=>{n=0;return cb({...tx,create:(ref,row)=>{n++;return tx.create(ref,row);}});},settings).then(result=>{writes+=n;settled?.(n);return result;});}};
  const options={...model.options,db,authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}},now:()=>1000,readActivationMode:()=>mode,
    canUseLegacyFieldForm,readTimestamp:v=>({seconds:v.seconds+900,nanoseconds:v.nanoseconds})};
  const services={...createDailySafetyRevisionService(options),...createDailySafetyRevisionSignatureService(options),...createDailySafetyRevisionAssignmentService(options)};
  await exerciseDailyRevisionJourney({fixture:f,service:services,readRevision:async()=>structuredClone(model.docs.get(f.groups[0][0])),writeCount:()=>writes});
  return {...model,f,options,request:()=>({auth:f.auth(f.author),data:{...f.completion,expectedRevisionFingerprint:model.docs.get(f.groups[0][0]).signoffRequirement.revisionFingerprint}}),
    make:()=>createDailySafetyRevisionCompletionService(options),writes:()=>writes,setMode:v=>mode=v,onSettled:fn=>settled=fn};
}
const denied={code:'permission-denied',message:'Daily safety recovery is unavailable.'};
function service(f){const {serverTimestamp,...v}=f.options;return create(v);}
function signatureRequest(f){const row=f.docs.get(f.f.groups[3][1]);const {signature,confirmed,...data}=row.request;return {auth:f.f.auth(f.f.attendee),data};}
test('fresh recovery service confirms own signature without browser signature, mutation or response disclosure',async()=>{
  const f=await completionFixture(),request=signatureRequest(f),before=structuredClone([...f.docs]),writes=f.writes();
  const result=await service(f).recoverMyDailySafetySignature(request);
  assert.deepEqual(result,f.docs.get(f.f.groups[3][1]).result);assert.equal(Object.hasOwn(result,'signature'),false);
  assert.equal(Object.hasOwn(result,'request'),false);assert.deepEqual([...f.docs],before);assert.equal(f.writes(),writes);
});
test('fresh own completion recovery reuses read-only current authorization and never finalizes missing completion',async()=>{
  const f=await completionFixture(),request=f.request();await assert.rejects(service(f).recoverMyDailySafetyCompletion(request),denied);
  const receipt=await f.make().finalizeRevision(request),before=structuredClone([...f.docs]),writes=f.writes();
  assert.deepEqual(await service(f).recoverMyDailySafetyCompletion(request),receipt);assert.deepEqual([...f.docs],before);assert.equal(f.writes(),writes);
});
test('wrong account, descriptor substitution, body authority and malformed operation rows deny uniformly without writes',async()=>{
  const mutations=[(f,r)=>{r.auth=f.f.auth(f.f.author);},(_f,r)=>{r.data.projectId='different-project';},
    (_f,r)=>{r.data.slotId='supervisor';},(_f,r)=>{r.data.expectedRevisionFingerprint='0'.repeat(64);},
    (_f,r)=>{r.data.idempotencyKey='different-original-operation';},(_f,r)=>{r.data.correlationId='different-correlation';},
    (_f,r)=>{r.data.signature='browser supplied';},(_f,r)=>{r.data.actorUid='other';},
    f=>{f.docs.delete(f.f.groups[3][1]);},f=>{f.docs.get(f.f.groups[3][1]).request.signature='tampered';},
    f=>{f.docs.get(f.f.groups[3][1]).result.signatureId='0'.repeat(64);},
    f=>{f.docs.get(f.f.groups[3][1]).extra='secret';}];
  for(const mutate of mutations){const f=await completionFixture(),r=signatureRequest(f);mutate(f,r);const before=structuredClone([...f.docs]),writes=f.writes();
    await assert.rejects(service(f).recoverMyDailySafetySignature(r),denied);assert.deepEqual([...f.docs],before);assert.equal(f.writes(),writes);}
});
test('revoked current account, project membership, assignment and stale session deny recovered signature',async()=>{
  for(const mutate of [f=>{f.f.auths.get(f.f.attendee).disabled=true;},f=>{f.f.auths.get(f.f.attendee).tokensValidAfterTime=new Date(999000).toISOString();},
    f=>{f.docs.get('projects/'+f.f.project).memberUids=[];},f=>{f.docs.delete(f.f.groups[2][0]);},
    (_f,r)=>{r.auth.token.exp=999;}]){
    const f=await completionFixture(),r=signatureRequest(f);mutate(f,r);const before=structuredClone([...f.docs]);
    await assert.rejects(service(f).recoverMyDailySafetySignature(r),denied);assert.deepEqual([...f.docs],before);}
});
test('activation and session changes after asynchronous settlement suppress receipt',async()=>{
  for(const kind of ['signature','completion'])for(const change of ['activation','session']){
    const f=await completionFixture();if(kind==='completion')await f.make().finalizeRevision(f.request());
    const r=kind==='signature'?signatureRequest(f):f.request(),before=structuredClone([...f.docs]);let calls=0;
    f.onSettled(()=>{calls++;if(calls===(kind==='signature'?2:1)){
      if(change==='activation')f.setMode('disabled');else f.f.auths.get(r.auth.uid).disabled=true;}});
    await assert.rejects(service(f)[kind==='signature'?'recoverMyDailySafetySignature':'recoverMyDailySafetyCompletion'](r),denied);
    assert.deepEqual([...f.docs],before);
  }
});
test('disabled callable candidates never inspect body or backend, and sanitize failures',async()=>{
  let touched=0;const trap=new Proxy({},{get(){touched++;throw Error('private backend detail');}});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  class Timestamp{}class FieldValue{static serverTimestamp(){throw Error('must not write');}}
  let mode='disabled';const routes=createCallable({onCall:(_settings,handler)=>handler,HttpsError,db:trap,authApi:trap,Timestamp,FieldValue,
    now:()=>1000,readActivationMode:()=>mode,serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',canUseLegacyFieldForm:()=>true});
  assert.deepEqual(Object.keys(routes),['recoverMyDailySafetySignatureV1','recoverMyDailySafetyCompletionV1']);
  const r={get data(){touched++;throw Error('private body detail');}};
  for(const route of Object.values(routes))await assert.rejects(route(r),e=>!e.message.includes('private'));
  assert.equal(touched,0);mode='enabled';await assert.rejects(routes.recoverMyDailySafetySignatureV1({auth:null}),e=>e.code==='unauthenticated'&&!e.message.includes('private'));
  assert.equal(touched,0);
});
test('both callable routes use trusted timestamp binding and return only actual reconciled receipts',async()=>{
  const f=await completionFixture(),completion=await f.make().finalizeRevision(f.request()),before=structuredClone([...f.docs]),writes=f.writes();
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){throw Error('recovery must never request a write timestamp');}}
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const convert=(v,key)=>{if(v===null||typeof v!=='object')return v;
    if(key==='createdAt'&&Object.keys(v).length===2&&Object.hasOwn(v,'seconds')&&Object.hasOwn(v,'nanoseconds'))return new Timestamp(v.seconds+900,v.nanoseconds);
    return Array.isArray(v)?v.map(x=>convert(x)):Object.fromEntries(Object.entries(v).map(([k,x])=>[k,convert(x,k)]));};
  const wrap=s=>s.docs?{...s,docs:s.docs.map(wrap)}:{...s,data:()=>convert(s.data())};
  const db={...f.options.db,runTransaction:(cb,settings)=>f.options.db.runTransaction(tx=>cb({get:async ref=>wrap(await tx.get(ref))}),settings)};
  const routes=createCallable({onCall:(_options,handler)=>handler,HttpsError,db,authApi:f.options.authApi,Timestamp,FieldValue,now:f.options.now,
    readActivationMode:f.options.readActivationMode,serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',canUseLegacyFieldForm});
  assert.deepEqual(await routes.recoverMyDailySafetySignatureV1(signatureRequest(f)),f.docs.get(f.f.groups[3][1]).result);
  assert.deepEqual(await routes.recoverMyDailySafetyCompletionV1(f.request()),completion);
  assert.deepEqual([...f.docs],before);assert.equal(f.writes(),writes);
});
