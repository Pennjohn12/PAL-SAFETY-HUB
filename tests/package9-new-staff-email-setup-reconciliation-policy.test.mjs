import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const outcomePolicy=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js');
const {classifyEmailSetupReconciliation}=require(
  '../functions-account-admin/new-staff-email-setup-reconciliation-policy.js');

const NOW=1_800_000_000;
const denial={code:'permission-denied'};

function baseFixture({version=2}={}){
  const operator={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const operatorCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...operator,ageSeconds:60},operatorCurrent,
    issuerCurrent:operatorCurrent,targetEmail:'new@example.com',intendedRole:'office',
    idempotencyKey:'request_123456789',now:NOW}).nextRecord;
  const fence=provenance.fenceCreation({reservation:reserved,
    issuer:{...operator,ageSeconds:60},issuerCurrent:operatorCurrent,now:NOW}).nextRecord;
  const createReceipt={source:'acknowledged-createUser-result',operationId:fence.operationId,
    uid:fence.targetUid,email:fence.targetEmail,authCreatedAt:NOW*1000};
  const disabledAuth={uid:fence.targetUid,email:fence.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:fence,createReceipt,
    currentAuth:disabledAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const invitationSecret='S'.repeat(43);
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt,currentAuth:disabledAuth,
    audit3:originAudit,profile,issuer:operator,issuerCurrent:operatorCurrent,invitationSecret,
    now:NOW});
  let setup=reservation.nextRecord,activationAudit=null;
  if(version===2){const activation=setupPolicy.fenceActivationAttempt({origin,createReceipt,
      currentAuth:disabledAuth,audit3:originAudit,profile,issuer:operator,
      issuerCurrent:operatorCurrent,invitationSecret,setup,
      activationAttemptId:'b'.repeat(64),now:NOW+1});
    setup=activation.nextRecord;activationAudit=activation.event;}
  const claim={schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',operationId:origin.operationId,
    setupId:setup.setupId,createdAt:setup.createdAt};
  return {operationId:origin.operationId,claim,setup,reservationAudit:reservation.event,
    activationAudit,outcome:null,outcomeAudit:null,origin,originAudit,profile,createReceipt,
    operator,operatorCurrent,currentAuth:disabledAuth,now:version===1?NOW+1:NOW+2};
}

function withOutcome(f,{confirmed=true,decidedAt=f.now}={}){
  const providerEnableResult=confirmed?{source:'acknowledged-updateUser-disabled-false-result',
    operationId:f.setup.operationId,setupId:f.setup.setupId,
    activationAttemptId:f.setup.activationAttemptId,uid:f.setup.targetUid,
    email:f.setup.targetEmail,authCreatedAt:f.setup.targetAuthCreatedAt,disabled:false}:null;
  const currentAuth={...f.currentAuth,disabled:false};
  const decided=outcomePolicy.decideActivationOutcome({setup:f.setup,
    activationAudit:f.activationAudit,origin:f.origin,originAudit:f.originAudit,
    profile:f.profile,createReceipt:f.createReceipt,providerEnableResult,
    currentAuth,now:decidedAt});
  return {...f,outcome:decided.nextRecord,outcomeAudit:decided.event,currentAuth};
}

function assertNoAuthority(value){
  for(const key of ['enableAuthorized','reDisableAuthorized','profileActivationAuthorized',
    'roleActivationAuthorized','repairAuthorized','adoptionAuthorized','automaticRetry',
    'providerQuiescenceEstablished'])assert.equal(value[key],false,key);
  assert.equal(value.operatorModel,'ONE_FRESH_ADMIN_MFA_MANUAL_FIRST');
}
function at(f,now,extra={}){return {...f,...extra,now,
  operator:{...f.operator,authTime:now-60}};}

test('version-one reservation stays observational until exact expiry',()=>{
  const active=baseFixture({version:1});
  const observed=classifyEmailSetupReconciliation(active);
  assert.equal(observed.decision,'OBSERVE_ACTIVE_RESERVATION');
  assert.equal(observed.deadline,active.setup.expiresAt);
  assertNoAuthority(observed);
  const expired=classifyEmailSetupReconciliation(at(active,active.setup.expiresAt));
  assert.equal(expired.decision,'REQUIRE_RESERVATION_EXPIRY_REVIEW');
  assert.equal(expired.operatorReviewRequired,true);
  assertNoAuthority(expired);
});

test('version-one unexpected enabled state requires review without provider authority',()=>{
  const f=baseFixture({version:1});
  const active=classifyEmailSetupReconciliation({...f,
    currentAuth:{...f.currentAuth,disabled:false}});
  assert.equal(active.decision,'REQUIRE_UNEXPECTED_ENABLED_REVIEW');
  const expired=classifyEmailSetupReconciliation(at(f,f.setup.expiresAt,
    {currentAuth:{...f.currentAuth,disabled:false}}));
  assert.equal(expired.decision,'REQUIRE_UNEXPECTED_ENABLED_REVIEW');
  assertNoAuthority(active);assertNoAuthority(expired);
});

test('version-one rejects any activation audit or outcome path',()=>{
  const f=baseFixture({version:1});
  for(const changed of [
    {...f,activationAudit:{}},{...f,outcome:{}},{...f,outcomeAudit:{}},
  ])assert.throws(()=>classifyEmailSetupReconciliation(changed),denial);
});

test('active version-two fence separates disabled observation from enabled review',()=>{
  const f=baseFixture();
  const disabled=classifyEmailSetupReconciliation(f);
  assert.equal(disabled.decision,'OBSERVE_ACTIVE_FENCE_DISABLED');
  assert.equal(disabled.deadline,NOW+301);
  assertNoAuthority(disabled);
  const enabled=classifyEmailSetupReconciliation({...f,
    currentAuth:{...f.currentAuth,disabled:false}});
  assert.equal(enabled.decision,'REQUIRE_ACTIVE_FENCE_ENABLED_REVIEW');
  assertNoAuthority(enabled);
});

test('expired version-two fence distinguishes disabled quarantine from enabled ambiguity',()=>{
  const f=baseFixture(),now=NOW+301;
  const disabled=classifyEmailSetupReconciliation(at(f,now));
  assert.equal(disabled.decision,'REQUIRE_EXPIRED_FENCE_QUARANTINE_REVIEW');
  const enabled=classifyEmailSetupReconciliation(at(f,now,
    {currentAuth:{...f.currentAuth,disabled:false}}));
  assert.equal(enabled.decision,'REQUIRE_PROVIDER_AMBIGUITY_REVIEW');
  assertNoAuthority(disabled);assertNoAuthority(enabled);
});

test('complete immutable quarantine is observed only while enabled drift needs review',()=>{
  const f=withOutcome(baseFixture(),{confirmed:false});
  const disabled=classifyEmailSetupReconciliation({...f,
    currentAuth:{...f.currentAuth,disabled:true}});
  assert.equal(disabled.decision,'OBSERVE_QUARANTINED_DISABLED');
  const enabled=classifyEmailSetupReconciliation(f);
  assert.equal(enabled.decision,'REQUIRE_QUARANTINED_ENABLED_REVIEW');
  assertNoAuthority(disabled);assertNoAuthority(enabled);
});

test('confirmed window stays observational and expiry returns to manual review',()=>{
  const f=withOutcome(baseFixture());
  const active=classifyEmailSetupReconciliation(f);
  assert.equal(active.decision,'OBSERVE_CONFIRMED_WINDOW');
  assert.equal(active.operatorReviewRequired,false);
  const disabled=classifyEmailSetupReconciliation({...f,
    currentAuth:{...f.currentAuth,disabled:true}});
  assert.equal(disabled.decision,'OBSERVE_CONFIRMED_WINDOW_DISABLED');
  const expired=classifyEmailSetupReconciliation(at(f,NOW+301));
  assert.equal(expired.decision,'REQUIRE_CONFIRMED_WINDOW_EXPIRY_REVIEW');
  assertNoAuthority(active);assertNoAuthority(disabled);assertNoAuthority(expired);
});

test('partial corrupt or cross-bound durable outcomes deny',()=>{
  const f=withOutcome(baseFixture());
  for(const changed of [
    {...f,outcomeAudit:null},{...f,outcome:null},
    {...f,outcome:{...f.outcome,operationId:'c'.repeat(64)}},
    {...f,outcome:{...f.outcome,setupWindowExpiresAt:f.outcome.setupWindowExpiresAt+1}},
    {...f,outcomeAudit:{...f.outcomeAudit,reason:'ALTERED'}},
  ])assert.throws(()=>classifyEmailSetupReconciliation(changed),denial);
});

test('coherent confirmed or quarantine outcome from the future denies',()=>{
  for(const confirmed of [true,false]){
    const f=withOutcome(baseFixture(),{confirmed});
    assert.ok(f.outcome.decidedAt>f.setup.activationStartedAt);
    assert.throws(()=>classifyEmailSetupReconciliation(at(f,
      f.outcome.decidedAt-1)),denial);
  }
});

test('exact operation target profile and fresh Auth identity stay bound',()=>{
  const f=baseFixture();
  for(const changed of [
    {...f,operationId:'c'.repeat(64)},
    {...f,claim:{...f.claim,setupId:'c'.repeat(64)}},
    {...f,claim:{...f.claim,createdAt:f.claim.createdAt+1}},
    {...f,profile:{...f.profile,disabled:false}},
    {...f,currentAuth:{...f.currentAuth,uid:'other-user'}},
    {...f,currentAuth:{...f.currentAuth,email:'other@example.com'}},
    {...f,currentAuth:{...f.currentAuth,createdAt:f.currentAuth.createdAt+1}},
  ])assert.throws(()=>classifyEmailSetupReconciliation(changed),denial);
});

test('operator must remain active Admin with fresh phone MFA and cannot self-target',()=>{
  const f=baseFixture();
  for(const changed of [
    {...f,operator:{...f.operator,authTime:NOW-301}},
    {...f,operator:{...f.operator,factorType:'totp'}},
    {...f,operatorCurrent:{...f.operatorCurrent,accountState:'disabled'}},
    {...f,operator:{...f.operator,uid:f.setup.targetUid},operatorCurrent:{...f.operatorCurrent,
      uid:f.setup.targetUid}},
  ])assert.throws(()=>classifyEmailSetupReconciliation(changed),denial);
});

test('policy is pure unwired and cannot mutate Auth profiles roles or durable records',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-reconciliation-policy.js',import.meta.url),
  'utf8');
  for(const forbidden of ['firebase-admin','updateUser(','createUser(','deleteUser(',
    'setCustomUserClaims','generatePasswordResetLink','sendEmail','sendSms','onCall(',
    'onRequest(','setInterval','setTimeout','runTransaction','collection(','doc(','create('])
    assert.equal(source.includes(forbidden),false,forbidden);
  for(const required of ['reDisableAuthorized:false','providerQuiescenceEstablished:false',
    'ONE_FRESH_ADMIN_MFA_MANUAL_FIRST'])assert.ok(source.includes(required),required);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-email-setup-reconciliation-policy'),false);
});
