import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryResumeStore,createPrivilegedFactorRecoveryResumeWorker}=
  require('../functions/privileged-factor-recovery-resume-store');
const {createPrivilegedFactorRecoverySecurityEvent}=require('../functions/privileged-factor-recovery-security-event');
const clone=v=>v===undefined?undefined:structuredClone(v),now=2_000_000_000,operationId='a'.repeat(64);
class FakeDb{constructor(rows){this.rows=new Map(Object.entries(rows).map(([k,v])=>[k,clone(v)]));this.queue=Promise.resolve();}
  collection(name){return{doc:id=>({path:`${name}/${id}`})};}
  async runTransaction(fn){const run=this.queue.then(async()=>{const work=new Map([...this.rows].map(([k,v])=>[k,clone(v)]));
    const tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),update:(ref,v)=>{if(!work.has(ref.path))throw Error('missing');work.set(ref.path,{...work.get(ref.path),...clone(v)});}};
    const result=await fn(tx);this.rows=work;return result;});this.queue=run.catch(()=>{});return run;}}
function row(overrides={}){return{schemaVersion:'P9_FACTOR_RECOVERY_RESUME_JOB_V1',jobId:operationId,operationId,
  requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:'SERVER_PROOF_RECORD_123456',
  status:'pending',executionStage:'claimed',attempts:0,maxAttempts:5,leaseId:null,leaseExpiresAt:null,
  createdAt:now-10,updatedAt:now-10,completedAt:null,...overrides};}
function claim(value){return{schemaVersion:'P9_FACTOR_RECOVERY_TRANSACTION_V1',operationId,requestFingerprint:operationId,
  subjectUid:value.subjectUid,action:value.action,version:1,proofId:value.proofId,kind:'recovery-code',
  verifierUid:'pal-recovery-code-v1',verifiedAt:value.createdAt-1,expiresAt:value.createdAt+299,consumedAt:value.createdAt};}
function setup(value=row(),clock=()=>now){const claimValue=claim(value),event=createPrivilegedFactorRecoverySecurityEvent({
  eventType:'RECOVERY_STARTED',operationId,subjectUid:value.subjectUid,action:value.action,createdAt:claimValue.consumedAt}),
  db=new FakeDb({[`privilegedFactorRecoveryResumeJobs/${operationId}`]:value,
  [`privilegedFactorRecoveryClaims/${operationId}`]:claimValue,
  [`privilegedFactorRecoverySecurityEvents/${event.eventId}`]:event});let n=1;
  const store=createPrivilegedFactorRecoveryResumeStore({db,randomBytes:()=>new Uint8Array(16).fill(n++),now:clock,leaseSeconds:60});
  return{db,store,request:{operationId,subjectUid:'admin-target',action:'lost-factor-recovery'}};}
const denied=e=>e?.code==='permission-denied';

test('concurrent resume leases have one winner and increment attempts transactionally',async()=>{
  const env=setup(),results=await Promise.all([env.store.lease(env.request),env.store.lease(env.request)]);
  assert.equal(results.filter(Boolean).length,1);const winner=results.find(Boolean);assert.deepEqual(winner.request,{operationId,
    subjectUid:'admin-target',action:'lost-factor-recovery',proofId:null,leaseId:winner.leaseId});
  const stored=env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`);
  assert.equal(stored.status,'leased');assert.equal(stored.attempts,1);assert.equal(stored.leaseExpiresAt,now+60);
});

test('expired lease can be taken over and attempts stop at the fixed maximum',async()=>{
  let clock=now;const env=setup(row({status:'leased',attempts:4,leaseId:Buffer.alloc(16,9).toString('base64url'),
    leaseExpiresAt:now-1,createdAt:now-100,updatedAt:now-61}),()=>clock);
  const last=await env.store.lease(env.request);assert.equal(last.attempt,5);
  clock=now+61;assert.equal(await env.store.lease(env.request),null);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).attempts,5);
});

test('active complete and malformed jobs never produce a recovery request',async()=>{
  assert.equal(await setup(row({status:'leased',attempts:1,leaseId:Buffer.alloc(16,8).toString('base64url'),
    leaseExpiresAt:now+60,updatedAt:now})).store.lease(setup().request),null);
  assert.equal(await setup(row({status:'complete',executionStage:'complete',attempts:1,updatedAt:now,completedAt:now})).store.lease(setup().request),null);
  assert.equal(await setup(row({status:'leased',executionStage:'pre-revoke',attempts:1,
    leaseId:Buffer.alloc(16,7).toString('base64url'),leaseExpiresAt:now-1,createdAt:now-100,updatedAt:now-61})).store.lease(setup().request),null);
  const corrupt=setup(row({maxAttempts:6}));await assert.rejects(corrupt.store.lease(corrupt.request),denied);
});

test('status stage attempt and chronology cross-products reject impossible persisted jobs',async()=>{
  const active=Buffer.alloc(16,6).toString('base64url'),cases=[
    {executionStage:'pre-revoke'},{executionStage:'clear'},{executionStage:'post-revoke'},{executionStage:'verify'},
    {attempts:1},{updatedAt:now-9},
    {status:'leased',executionStage:'complete',attempts:1,leaseId:active,leaseExpiresAt:now+60,updatedAt:now},
    {status:'leased',attempts:0,leaseId:active,leaseExpiresAt:now+60,updatedAt:now},
    {status:'complete',executionStage:'claimed',attempts:1,updatedAt:now,completedAt:now},
    {status:'complete',executionStage:'complete',attempts:0,updatedAt:now,completedAt:now}
  ];
  for(const overrides of cases){const env=setup(row(overrides));await assert.rejects(env.store.lease(env.request),denied);}
});

test('missing or corrupt start event denies before lease mutation',async()=>{
  for(const mode of ['missing','corrupt']){const env=setup(),key=[...env.db.rows.keys()].find(x=>
      x.startsWith('privilegedFactorRecoverySecurityEvents/'));
    if(mode==='missing')env.db.rows.delete(key);else env.db.rows.get(key).createdAt++;
    const before=structuredClone(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`));
    await assert.rejects(env.store.lease(env.request),denied);
    assert.deepEqual(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`),before);}
});

test('worker sends only the leased null-proof request through the recovery service state machine',async()=>{
  const env=setup(),calls=[],worker=createPrivilegedFactorRecoveryResumeWorker({store:env.store,recoveryService:{recover:async value=>{
    calls.push(clone(value));return{status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:true};}}});
  const result=await worker.run(env.request);assert.equal(result.status,'PROCESSED');assert.deepEqual(calls,[{operationId,
    subjectUid:'admin-target',action:'lost-factor-recovery',proofId:null,leaseId:result.leaseId}]);
});

test('resume primitives remain local unwired named-document code',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-resume-store.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-resume-store|createPrivilegedFactorRecoveryResume/);
  assert.doesNotMatch(source,/\.where\(|\.list|\.get\(\)|firebase-admin|firebase-functions|onCall|onRequest|process\.env/i);
  assert.match(source,/privilegedFactorRecoveryResumeJobs/);assert.match(source,/proofId:null/);});
