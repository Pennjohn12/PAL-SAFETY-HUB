import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const {reserveEmailSetup,fenceActivationAttempt,validateCanonicalSetup}=require(
  '../functions-account-admin/new-staff-email-setup-activation-policy.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
function fixture(){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const fenced=provenance.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW}).nextRecord;
  const createReceipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000};
  const currentAuth={uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt,currentAuth,now:NOW});
  const origin=confirmed.nextRecord,audit3=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const base={origin,createReceipt,currentAuth,audit3,profile,issuer,issuerCurrent,
    invitationSecret:'S'.repeat(43),now:NOW};
  return {base,attempt:'b'.repeat(64)};
}

test('reserves one hashed invitation without changing denied profile',()=>{
  const f=fixture(),value=reserveEmailSetup(f.base);
  assert.equal(value.decision,'RESERVE_EMAIL_SETUP');assert.equal(value.nextRecord.version,1);
  assert.equal(value.nextRecord.status,'invitation-reserved');
  assert.equal(value.nextRecord.invitationHash.length,64);
  assert.equal(JSON.stringify(value).includes(f.base.invitationSecret),false);
  assert.equal(f.base.profile.disabled,true);
});

test('exact reservation replay observes and mismatched proof or account denies',()=>{
  const f=fixture(),first=reserveEmailSetup(f.base);
  assert.equal(reserveEmailSetup({...f.base,existing:first.nextRecord}).decision,'OBSERVE_ONLY');
  assert.throws(()=>reserveEmailSetup({...f.base,invitationSecret:'T'.repeat(43),
    existing:first.nextRecord}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,profile:{...f.base.profile,
    staffSetupOperationId:'c'.repeat(64)}}),denial);
});

test('fences one activation attempt as unknown outcome with immutable audit',()=>{
  const f=fixture(),reserved=reserveEmailSetup(f.base);
  const value=fenceActivationAttempt({...f.base,setup:reserved.nextRecord,
    activationAttemptId:f.attempt,now:NOW+1});
  assert.equal(value.decision,'FENCE_ACTIVATION_ATTEMPT');
  assert.equal(value.nextRecord.status,'activation-outcome-unknown');
  assert.equal(value.nextRecord.enableOutcome,'unknown');assert.equal(value.event.version,2);
  assert.equal(f.base.profile.disabled,true);
});

test('same attempt replay observes while a second attempt is permanently denied',()=>{
  const f=fixture(),reserved=reserveEmailSetup(f.base);
  const fenced=fenceActivationAttempt({...f.base,setup:reserved.nextRecord,
    activationAttemptId:f.attempt,now:NOW+1});
  assert.equal(fenceActivationAttempt({...f.base,setup:fenced.nextRecord,
    activationAttemptId:f.attempt,now:NOW+2}).decision,'OBSERVE_ONLY');
  assert.throws(()=>fenceActivationAttempt({...f.base,setup:fenced.nextRecord,
    activationAttemptId:'c'.repeat(64),now:NOW+2}),denial);
});

test('stale setup, disabled issuer and explicit target Auth drift deny',()=>{
  const f=fixture(),reserved=reserveEmailSetup(f.base);
  assert.throws(()=>fenceActivationAttempt({...f.base,setup:reserved.nextRecord,
    activationAttemptId:f.attempt,now:NOW+900}),denial);
  assert.throws(()=>fenceActivationAttempt({...f.base,setup:reserved.nextRecord,
    activationAttemptId:f.attempt,issuerCurrent:{...f.base.issuerCurrent,authDisabled:true}}),
  denial);
  assert.throws(()=>fenceActivationAttempt({...f.base,setup:reserved.nextRecord,
    activationAttemptId:f.attempt,currentAuth:{...f.base.currentAuth,disabled:false}}),denial);
});

test('strict schemas reject malformed, cross-account and weak secrets',()=>{
  const f=fixture();
  assert.throws(()=>reserveEmailSetup({...f.base,invitationSecret:'short'}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,profile:{...f.base.profile,extra:true}}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,issuer:{...f.base.issuer,uid:'admin-2'}}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,audit3:{...f.base.audit3,actorUid:'admin-2'}}),
    denial);
  const reserved=reserveEmailSetup(f.base);
  assert.throws(()=>fenceActivationAttempt({...f.base,
    setup:{...reserved.nextRecord,status:'activation-outcome-unknown'},
    activationAttemptId:f.attempt}),denial);
  assert.throws(()=>fenceActivationAttempt({...f.base,setup:null,
    activationAttemptId:f.attempt}),denial);
});

test('Admin MFA identity and every immutable setup binding are exact',()=>{
  const f=fixture(),reserved=reserveEmailSetup(f.base),setup=reserved.nextRecord;
  for(const issuer of [{...f.base.issuer,factorType:'totp'},
    ...[null,undefined,123,true,[]].map(factorUid=>({...f.base.issuer,factorUid})),
    {...f.base.issuer,factorUid:''},{...f.base.issuer,email:'ADMIN@example.com'}])
    assert.throws(()=>reserveEmailSetup({...f.base,issuer}),denial);
  for(const changed of [{...setup,schemaVersion:'wrong'},{...setup,version:1.5},
    {...setup,version:'1'},{...setup,setupId:'d'.repeat(64)},
    {...setup,issuerUid:'admin-2'},{...setup,targetAuthCreatedAt:setup.targetAuthCreatedAt+1}])
    assert.throws(()=>fenceActivationAttempt({...f.base,setup:changed,
      activationAttemptId:f.attempt,now:NOW+1}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,existing:{...setup,createdAt:NOW+2},now:NOW+1}),
    denial);
  assert.throws(()=>reserveEmailSetup({...f.base,existing:{...setup,issuerUid:'admin-2'}}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,
    existing:{...setup,targetAuthCreatedAt:setup.targetAuthCreatedAt+1}}),denial);
  assert.throws(()=>reserveEmailSetup({...f.base,existing:setup,now:NOW+900,
    issuer:{...f.base.issuer,authTime:NOW+850}}),denial);
  for(const changed of [{...setup,targetUid:null},{...setup,targetUid:123},
    {...setup,issuerUid:undefined},{...setup,issuerUid:true}])
    assert.throws(()=>fenceActivationAttempt({...f.base,setup:changed,
      activationAttemptId:f.attempt,now:NOW+1}),denial);
  const changedIssuer={...f.base.issuer,uid:'admin-2'};
  assert.throws(()=>fenceActivationAttempt({...f.base,setup,
    issuer:changedIssuer,issuerCurrent:{...f.base.issuerCurrent,uid:'admin-2'},
    activationAttemptId:f.attempt,now:NOW+1}),denial);
});

test('shared setup validator derives identity and enforces origin chronology',()=>{
  const f=fixture(),setup=reserveEmailSetup(f.base).nextRecord;
  assert.equal(validateCanonicalSetup(setup,{origin:f.base.origin,
    audit3:f.base.audit3}),setup);
  assert.throws(()=>validateCanonicalSetup({...setup,setupId:'d'.repeat(64)},
    {origin:f.base.origin,audit3:f.base.audit3}),denial);
  assert.throws(()=>validateCanonicalSetup({...setup,invitationHash:'e'.repeat(64)},
    {origin:f.base.origin,audit3:f.base.audit3}),denial);
  assert.throws(()=>validateCanonicalSetup(setup,{origin:f.base.origin,
    audit3:{...f.base.audit3,occurredAt:setup.createdAt+1}}),denial);
});

test('policy has no provider, link, delivery, enablement or endpoint surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-activation-policy.js',import.meta.url),
  'utf8');
  for(const forbidden of ['firebase-admin','generatePasswordResetLink','updateUser(',
    'sendEmail','sendSms','onCall(','onRequest('])assert.equal(source.includes(forbidden),false);
  assert.equal(source.includes('enabled:true'),false);
  assert.match(source,/activation-outcome-unknown/);
});
