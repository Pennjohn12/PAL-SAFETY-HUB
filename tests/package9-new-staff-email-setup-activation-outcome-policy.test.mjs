import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const {decideActivationOutcome}=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js');

const NOW=1_800_000_000;
const denial={code:'permission-denied'};

function fixture(){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const creationFence=provenance.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW}).nextRecord;
  const createReceipt={source:'acknowledged-createUser-result',
    operationId:creationFence.operationId,uid:creationFence.targetUid,
    email:creationFence.targetEmail,authCreatedAt:NOW*1000};
  const disabledAuth={uid:creationFence.targetUid,email:creationFence.targetEmail,
    createdAt:NOW*1000,disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:creationFence,createReceipt,
    currentAuth:disabledAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const invitationSecret='S'.repeat(43);
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt,currentAuth:disabledAuth,
    audit3:originAudit,profile,issuer,issuerCurrent,invitationSecret,now:NOW});
  const activation=setupPolicy.fenceActivationAttempt({origin,createReceipt,
    currentAuth:disabledAuth,audit3:originAudit,profile,issuer,issuerCurrent,invitationSecret,
    setup:reservation.nextRecord,activationAttemptId:'b'.repeat(64),now:NOW+1});
  const setup=activation.nextRecord,activationAudit=activation.event;
  const providerEnableResult={source:'acknowledged-updateUser-disabled-false-result',
    operationId:setup.operationId,setupId:setup.setupId,
    activationAttemptId:setup.activationAttemptId,uid:setup.targetUid,
    email:setup.targetEmail,authCreatedAt:setup.targetAuthCreatedAt,disabled:false};
  const currentAuth={...disabledAuth,disabled:false};
  return {setup,activationAudit,origin,originAudit,profile,createReceipt,
    providerEnableResult,currentAuth,now:NOW+2};
}

test('acknowledged enable plus fresh exact Auth confirms only a bounded setup window',()=>{
  const f=fixture(),value=decideActivationOutcome(f);
  assert.equal(value.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(value.setupWindowConfirmed,true);
  assert.equal(value.nextRecord.status,'enable-acknowledged-setup-window');
  assert.equal(value.nextRecord.setupWindowExpiresAt,NOW+301);
  assert.equal(value.nextRecord.reason,'ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH');
  assert.equal(value.nextRecord.targetEmail,f.setup.targetEmail);
  assert.equal(value.profileActivationAuthorized,false);
  assert.equal(value.enableAuthorized,false);
  assert.equal(value.automaticRetry,false);
});

test('lookup evidence without an acknowledged enable result quarantines',()=>{
  const f=fixture();
  const value=decideActivationOutcome({...f,providerEnableResult:null});
  assert.equal(value.decision,'QUARANTINE_ACTIVATION');
  assert.equal(value.nextRecord.reason,'ENABLE_ACKNOWLEDGEMENT_MISSING');
  assert.equal(value.setupWindowConfirmed,false);
});

test('ambiguous or mismatched provider evidence quarantines without retry authority',()=>{
  const f=fixture();
  for(const providerEnableResult of [
    {source:'ambiguous'},
    {...f.providerEnableResult,source:'lookup-only'},
    {...f.providerEnableResult,activationAttemptId:'c'.repeat(64)},
    {...f.providerEnableResult,uid:'other-user'},
    {...f.providerEnableResult,disabled:true},
  ]){
    const value=decideActivationOutcome({...f,providerEnableResult});
    assert.equal(value.decision,'QUARANTINE_ACTIVATION');
    assert.equal(value.nextRecord.reason,'ENABLE_ACKNOWLEDGEMENT_INVALID');
    assert.equal(value.automaticRetry,false);
    assert.equal(value.enableAuthorized,false);
  }
});

test('deadline expiry quarantines even otherwise exact acknowledged evidence',()=>{
  const f=fixture();
  const value=decideActivationOutcome({...f,now:NOW+301});
  assert.equal(value.decision,'QUARANTINE_ACTIVATION');
  assert.equal(value.nextRecord.reason,'ACTIVATION_DEADLINE_EXPIRED');
});

test('fresh Auth identity, enabled, verification and factor drift quarantine',()=>{
  const f=fixture();
  const cases=[
    [{...f.currentAuth,uid:'other-user'},'CURRENT_AUTH_IDENTITY_DRIFT'],
    [{...f.currentAuth,email:'other@example.com'},'CURRENT_AUTH_IDENTITY_DRIFT'],
    [{...f.currentAuth,createdAt:f.currentAuth.createdAt+1},'CURRENT_AUTH_IDENTITY_DRIFT'],
    [{...f.currentAuth,disabled:true},'CURRENT_AUTH_NOT_ENABLED'],
    [{...f.currentAuth,emailVerified:true},'CURRENT_AUTH_ALREADY_VERIFIED'],
    [{...f.currentAuth,enrolledFactors:['phone']},'CURRENT_AUTH_FACTORS_PRESENT'],
    [{...f.currentAuth,extra:true},'CURRENT_AUTH_EVIDENCE_INVALID'],
    [null,'CURRENT_AUTH_EVIDENCE_INVALID'],
  ];
  for(const [currentAuth,reason] of cases){
    const value=decideActivationOutcome({...f,currentAuth});
    assert.equal(value.decision,'QUARANTINE_ACTIVATION');
    assert.equal(value.nextRecord.reason,reason);
  }
});

test('durable setup, activation audit, origin and denied profile bindings are exact',()=>{
  const f=fixture();
  for(const changed of [
    {...f,setup:{...f.setup,version:1}},
    {...f,setup:{...f.setup,setupId:'c'.repeat(64)}},
    {...f,activationAudit:{...f.activationAudit,occurredAt:f.activationAudit.occurredAt+1}},
    {...f,originAudit:{...f.originAudit,actorUid:'admin-2'}},
    {...f,profile:{...f.profile,disabled:false}},
    {...f,profile:{...f.profile,role:'office'}},
    {...f,createReceipt:{...f.createReceipt,uid:'other-user'}},
  ])assert.throws(()=>decideActivationOutcome(changed),denial);
});

test('coherent alternate setup identity, invitation binding and chronology deny',()=>{
  const f=fixture(),alternate='c'.repeat(64);
  assert.throws(()=>decideActivationOutcome({...f,
    setup:{...f.setup,setupId:alternate},
    activationAudit:{...f.activationAudit,setupId:alternate,eventId:`${alternate}_2`},
    providerEnableResult:{...f.providerEnableResult,setupId:alternate}}),denial);
  assert.throws(()=>decideActivationOutcome({...f,
    setup:{...f.setup,invitationHash:'d'.repeat(64)}}),denial);
  const createdAt=f.originAudit.occurredAt-1;
  assert.throws(()=>decideActivationOutcome({...f,setup:{...f.setup,createdAt,
    expiresAt:createdAt+900}}),denial);
});

test('unfenced version-one setup can never produce an outcome record',()=>{
  const f=fixture();
  const setup={...f.setup,version:1,status:'invitation-reserved',activationAttemptId:null,
    activationStartedAt:null,enableOutcome:null};
  const activationAudit={...f.activationAudit,occurredAt:null};
  let produced;
  assert.throws(()=>{produced=decideActivationOutcome({...f,setup,activationAudit});},denial);
  assert.equal(produced,undefined);
});

test('exact immutable outcome replay observes and changed evidence cannot rewrite it',()=>{
  const f=fixture(),first=decideActivationOutcome(f);
  const reordered=Object.fromEntries(Object.entries(first.nextRecord).reverse());
  const replay=decideActivationOutcome({...f,now:f.now+10,existing:reordered});
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(replay.setupWindowConfirmed,false);
  assert.equal(replay.enableAuthorized,false);
  assert.throws(()=>decideActivationOutcome({...f,currentAuth:{...f.currentAuth,disabled:true},
    existing:first.nextRecord}),denial);
  assert.throws(()=>decideActivationOutcome({...f,existing:{...first.nextRecord,
    reason:'ALTERED'}}),denial);
});

test('a quarantined attempt cannot later be converted by new evidence',()=>{
  const f=fixture(),quarantine=decideActivationOutcome({...f,providerEnableResult:null});
  assert.throws(()=>decideActivationOutcome({...f,now:f.now+10,
    existing:quarantine.nextRecord}),denial);
  const observed=decideActivationOutcome({...f,providerEnableResult:null,now:f.now+10,
    existing:quarantine.nextRecord});
  assert.equal(observed.decision,'OBSERVE_ONLY');
  assert.equal(observed.automaticRetry,false);
});

test('quarantine replay binds the safe classification rather than raw invalid evidence',()=>{
  const f=fixture();
  const first=decideActivationOutcome({...f,providerEnableResult:{source:'ambiguous-one'}});
  const replay=decideActivationOutcome({...f,now:f.now+10,
    providerEnableResult:{source:'different-invalid-evidence'},existing:first.nextRecord});
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(replay.setupWindowConfirmed,false);
  assert.equal(replay.enableAuthorized,false);
});

test('policy remains pure and has no SDK, provider call, link, retry or profile mutation surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','updateUser(','generatePasswordResetLink',
    'sendEmail','sendSms','onCall(','onRequest(','setCustomUserClaims','automaticRetry:true',
    'profileActivationAuthorized:true'])assert.equal(source.includes(forbidden),false);
  assert.match(source,/acknowledged-updateUser-disabled-false-result/);
  assert.match(source,/activation-quarantined/);
});
