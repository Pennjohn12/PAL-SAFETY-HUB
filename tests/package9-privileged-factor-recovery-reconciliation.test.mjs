import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryReconciliationObserver}=require('../functions/privileged-factor-recovery-reconciliation');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');
const {createPrivilegedFactorRecoverySecurityEvent}=require('../functions/privileged-factor-recovery-security-event');
const now=2_400_000_000,proofId='P'.repeat(43),denied=e=>e?.code==='permission-denied';
function rows(overrides={}){const beforeFactors=[{uid:'old-factor',factorId:'totp'}],operationId=derivePrivilegedFactorOperationId({
  subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',action:'lost-factor-recovery',oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors,idempotencyKey:'RECONCILIATION_TEST_1'}),op={policyVersion:POLICY_VERSION,
    operationId,requestFingerprint:operationId,idempotencyKey:'RECONCILIATION_TEST_1',subjectUid:'admin-target',subjectRole:'admin',
    subjectAccessLevel:'admin',action:'lost-factor-recovery',status:'pending',version:1,oldFactorUid:'old-factor',
    newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors,approverUids:['admin-1','admin-2'],createdBy:'admin-1',createdAt:now-100,
    expiresAt:now+800,attempts:1,maxAttempts:5,revokeRequired:true,result:null},claim={schemaVersion:'P9_FACTOR_RECOVERY_TRANSACTION_V1',
      operationId,requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',version:1,proofId,
      kind:'recovery-code',verifierUid:'pal-recovery-code-v1',verifiedAt:now-20,expiresAt:now+280,consumedAt:now-10},
    job={schemaVersion:'P9_FACTOR_RECOVERY_RESUME_JOB_V1',jobId:operationId,operationId,requestFingerprint:operationId,
      subjectUid:'admin-target',action:'lost-factor-recovery',proofId,status:'leased',executionStage:'post-revoke',attempts:1,
      maxAttempts:5,leaseId:'L'.repeat(22),leaseExpiresAt:now-1,createdAt:now-10,updatedAt:now-5,completedAt:null},
    issuance={schemaVersion:'P9_RECOVERY_PROOF_ISSUANCE_V1',operationId,requestFingerprint:operationId,subjectUid:'admin-target',
      action:'lost-factor-recovery',kind:'recovery-code',verifierUid:'pal-recovery-code-v1',proofId,verifiedAt:now-20,
      expiresAt:now+280},audit={schemaVersion:'P9_FACTOR_RECOVERY_MECHANISM_V1',operationId,requestFingerprint:operationId,
      idempotencyKey:'RECONCILIATION_TEST_1',subjectUid:'admin-target',action:'lost-factor-recovery',approverUids:['admin-1','admin-2'],
      proofKind:'recovery-code',proofId,verifierUid:'pal-recovery-code-v1',verifiedAt:now-20,proofExpiresAt:now+280,consumedAt:now-10},
    proof={schemaVersion:'P9_RECOVERY_PROOF_V1',proofId,kind:'recovery-code',operationId,requestFingerprint:operationId,
      subjectUid:'admin-target',verifiedAt:now-20,expiresAt:now+280,verifierUid:'pal-recovery-code-v1',state:'consumed',
      consumedAt:now-10,consumedByOperationId:operationId};
  const storedJob={...job,...overrides},start=createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',
    operationId,subjectUid:'admin-target',action:'lost-factor-recovery',createdAt:claim.consumedAt}),map={
    [`privilegedFactorOperations/${operationId}`]:{schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation:op,
    stage:'proof-consumed',confirmedFactors:beforeFactors,claimedAttempts:0},[`privilegedFactorRecoveryClaims/${operationId}`]:claim,
    [`privilegedFactorRecoveryResumeJobs/${operationId}`]:storedJob,[`privilegedFactorRecoveryAudit/${operationId}`]:audit,
    [`privilegedFactorRecoveryProofIssuance/${operationId}`]:issuance,[`privilegedFactorRecoveryProofs/${proofId}`]:proof,
    [`privilegedFactorRecoverySecurityEvents/${start.eventId}`]:start};return{operationId,map};}
function setup(overrides={},factors=[]){const seeded=rows(overrides),reads=[];let authReads=0;
  const db={collection:name=>({doc:id=>({get:async()=>{const path=`${name}/${id}`;reads.push(path);
    return{exists:Object.hasOwn(seeded.map,path),data:()=>structuredClone(seeded.map[path])};}})})};
  const authApi={getUser:async uid=>{authReads++;return{uid,disabled:true,tokensValidAfterTime:now-50,
    multiFactor:{enrolledFactors:factors}};}};
  return{...seeded,reads,get authReads(){return authReads;},observer:createPrivilegedFactorRecoveryReconciliationObserver({db,authApi,now:()=>now})};}

test('expired post-revoke work is observation-only and classified from exact named evidence',async()=>{
  const env=setup();assert.deepEqual(await env.observer.observe({operationId:env.operationId}),
    {classification:'MANUAL_RECONCILIATION_FACTORS_CLEARED'});
  assert.equal(env.reads.length,8);assert.ok(env.reads.every(path=>!path.includes('*')));
  const present=setup({},[{uid:'old-factor',factorId:'totp'}]);assert.deepEqual(await present.observer.observe({operationId:present.operationId}),
    {classification:'MANUAL_RECONCILIATION_FACTORS_PRESENT'});
});

test('observer distinguishes retryable pre-auth work and rejects corrupted cross-product evidence',async()=>{
  const pending=setup({status:'pending',executionStage:'claimed',attempts:0,leaseId:null,leaseExpiresAt:null,
    updatedAt:now-10});assert.deepEqual(await pending.observer.observe({operationId:pending.operationId}),
    {classification:'RETRYABLE_BEFORE_AUTH'});
  const corrupt=setup({executionStage:'complete'});await assert.rejects(corrupt.observer.observe({operationId:corrupt.operationId}),denied);
  await assert.rejects(pending.observer.observe({operationId:pending.operationId,decision:'retry'}),denied);
});

test('operation stage and job status cross-product denies before Auth classification',async()=>{
  const cases=[
    {stage:'mechanism-required',job:{}},
    {stage:'factor-reset-confirmed',job:{}},
    {stage:'proof-consumed',job:{status:'complete',executionStage:'complete',attempts:1,leaseId:null,
      leaseExpiresAt:null,updatedAt:now,completedAt:now}}
  ];
  for(const item of cases){const env=setup(item.job);env.map[`privilegedFactorOperations/${env.operationId}`].stage=item.stage;
    await assert.rejects(env.observer.observe({operationId:env.operationId}),denied);assert.equal(env.authReads,0);}
});

test('Auth factor order is canonicalized while duplicate factor UIDs deny',async()=>{
  const reversed=setup({},[{uid:'z-factor',factorId:'totp'},{uid:'a-factor',factorId:'phone'}]);
  assert.deepEqual(await reversed.observer.observe({operationId:reversed.operationId}),
    {classification:'MANUAL_RECONCILIATION_FACTORS_PRESENT'});
  const duplicate=setup({},[{uid:'same-factor',factorId:'totp'},{uid:'same-factor',factorId:'phone'}]);
  await assert.rejects(duplicate.observer.observe({operationId:duplicate.operationId}),denied);
});

test('reconciliation code is unwired and has no mutation query list logging or platform construction',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-reconciliation.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-reconciliation|createPrivilegedFactorRecoveryReconciliationObserver/);
  assert.doesNotMatch(source,/\.set\(|\.update\(|\.create\(|\.delete\(|\.where\(|\.list|runTransaction|updateUser|revokeRefreshTokens|firebase-admin|firebase-functions|onCall|onRequest|console\.|logger\./i);
});
