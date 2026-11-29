import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const policy = require('../functions-account-admin/privileged-role-setup-invitation-policy.js');
const NOW = 1_800_000_000;
const KEY = 'invite_key_123456';
const FINGERPRINT = 'a'.repeat(64);
const MARKER = 'b'.repeat(64);
const denial = { code: 'permission-denied' };

function fixture() {
  const issuer = { uid: 'admin-1', email: 'admin@example.com', role: 'admin',
    factorType: 'phone', factorUid: 'admin-phone', authTime: NOW - 90, ageSeconds: 90 };
  const issuerCurrent = { uid: 'admin-1', role: 'admin', accessLevel: 'admin',
    accountState: 'active', profileDisabled: false, authDisabled: false,
    emailVerified: true };
  const target = { uid: 'employee-1', email: 'employee@example.com', role: 'employee',
    accessLevel: 'employee', accountState: 'active', profileDisabled: false,
    authUid: 'employee-1', authEmail: 'employee@example.com', authDisabled: false,
    emailVerified: true, authCreatedAt: NOW - 86_400, enrolledFactors: [] };
  const provenance = { uid: target.uid, authCreatedAt: target.authCreatedAt,
    markerId: MARKER, neverEnrolled: true };
  const targetSession = { uid: target.uid, email: target.email, emailVerified: true,
    authTime: NOW - 40, issuedAt: NOW - 35, revoked: false,
    secondFactor: false, sessionFingerprint: FINGERPRINT };
  return { issuer, issuerCurrent, target, provenance, targetSession };
}
function issue(f=fixture(), overrides={}) {
  return policy.issueInvitation({ issuer:f.issuer, issuerCurrent:f.issuerCurrent,target:f.target,
    provenance:f.provenance, intendedRole:'office', idempotencyKey:KEY,
    now:NOW, ...overrides });
}
function claim(f=fixture(), invitation=issue(f).nextRecord, overrides={}) {
  return policy.claimInvitation({ invitation, issuerCurrent:f.issuerCurrent,
    target:f.target, provenance:f.provenance, targetSession:f.targetSession,
    now:NOW+10, ...overrides });
}
function withPhone(f, enrolledAt=NOW+20) {
  return { ...f.target, enrolledFactors:[{ uid:'new-phone', factorId:'phone', enrolledAt }] };
}
function confirm(f=fixture(), invitation=claim(f).nextRecord, overrides={}) {
  return policy.confirmInvitation({ invitation, issuerCurrent:f.issuerCurrent,
    target:withPhone(f), claimFingerprint:FINGERPRINT, now:NOW+30, ...overrides });
}

test('issued invitation is setup-only, bounded, exact, and CAS-shaped', () => {
  const f=fixture();const result=issue(f);
  assert.equal(result.decision,'CREATE');
  assert.equal(result.expectedVersion,0);
  assert.equal(result.nextRecord.version,1);
  assert.equal(result.nextRecord.expiresAt-result.nextRecord.createdAt,900);
  assert.equal(result.nextRecord.intendedRole,'office');
  assert.equal(result.nextRecord.targetUid,f.target.uid);
  assert.equal(result.nextRecord.provenanceId,MARKER);
  assert.equal(result.event.transition,'CREATE');
  assert.equal('roleGrant' in result.nextRecord,false);
  assert.equal('phoneNumber' in result.nextRecord,false);
});

test('claim and factor confirmation require a current Employee and current Admin issuer', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  const claimed=claim(f,issued);
  assert.equal(claimed.decision,'CLAIM');
  assert.equal(claimed.expectedVersion,1);
  assert.equal(claimed.nextRecord.claim.sessionFingerprint,FINGERPRINT);
  const confirmed=confirm(f,claimed.nextRecord);
  assert.equal(confirmed.decision,'FACTOR_CONFIRM');
  assert.equal(confirmed.expectedVersion,2);
  assert.equal(confirmed.nextRecord.status,'factor-confirmed');
  assert.deepEqual(confirmed.nextRecord.factor,{uid:'new-phone',factorId:'phone',enrolledAt:NOW+20});
  assert.equal(confirmed.nextRecord.intendedRole,'office');
  assert.equal(confirmed.nextRecord.targetUid,f.target.uid);
  assert.equal('promotion' in confirmed,false);
});

test('issue defaults deny absent first-ever proof, enrolled target, or weak issuer', () => {
  const f=fixture();
  assert.throws(()=>issue(f,{provenance:undefined}),denial);
  assert.throws(()=>issue(f,{provenance:{...f.provenance,neverEnrolled:false}}),denial);
  assert.throws(()=>issue(f,{provenance:{...f.provenance,markerId:'x'}}),denial);
  assert.throws(()=>issue(f,{target:withPhone(f)}),denial);
  assert.throws(()=>issue(f,{issuer:{...f.issuer,role:'office'}}),denial);
  assert.throws(()=>issue(f,{issuerCurrent:{...f.issuerCurrent,authDisabled:true}}),denial);
  assert.throws(()=>issue(f,{issuer:{...f.issuer,ageSeconds:301}}),denial);
  assert.throws(()=>issue(f,{issuer:{...f.issuer,factorType:'password'}}),denial);
  assert.throws(()=>issue(f,{intendedRole:'employee'}),denial);
  assert.throws(()=>issue(f,{idempotencyKey:'short'}),denial);
});

test('exact issuance replay observes only, including after completion', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  assert.equal(issue(f,{existing:issued}).decision,'OBSERVE_ONLY');
  const confirmed=confirm(f,claim(f,issued).nextRecord).nextRecord;
  const observed=issue(f,{existing:confirmed,target:withPhone(f),provenance:undefined});
  assert.equal(observed.decision,'OBSERVE_ONLY');
  assert.equal(observed.nextRecord,null);
  assert.equal(observed.event,null);
  assert.throws(()=>issue(f,{existing:confirmed,intendedRole:'admin',target:withPhone(f)}),denial);
  assert.throws(()=>issue(f,{existing:confirmed,target:{...withPhone(f),email:'other@example.com',authEmail:'other@example.com'}}),denial);
});

test('same key with different intent cannot create or overwrite an invitation', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  assert.throws(()=>issue(f,{existing:issued,intendedRole:'admin'}),denial);
  assert.throws(()=>issue(f,{existing:issued,provenance:{...f.provenance,markerId:'c'.repeat(64)}}),denial);
  assert.throws(()=>issue(f,{existing:issued,target:{...f.target,authCreatedAt:f.target.authCreatedAt+1}}),denial);
  assert.throws(()=>issue(f,{existing:issued,idempotencyKey:'different_key_123456'}),denial);
  assert.throws(()=>claim(f,{...issued,requestFingerprint:'c'.repeat(64)}),denial);
});

test('only a fresh exact target session can claim; another claimant is denied', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  assert.throws(()=>claim(f,issued,{targetSession:{...f.targetSession,uid:'employee-2'}}),denial);
  assert.throws(()=>claim(f,issued,{targetSession:{...f.targetSession,authTime:NOW-301}}),denial);
  assert.throws(()=>claim(f,issued,{targetSession:{...f.targetSession,secondFactor:true}}),denial);
  assert.throws(()=>claim(f,issued,{provenance:{...f.provenance,markerId:'c'.repeat(64)}}),denial);
  const claimed=claim(f,issued).nextRecord;
  assert.equal(claim(f,claimed).decision,'OBSERVE_ONLY');
  assert.throws(()=>claim(f,claimed,{targetSession:{...f.targetSession,sessionFingerprint:'c'.repeat(64)}}),denial);
});

test('claims and confirmations deny issuer or target drift', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  assert.throws(()=>claim(f,issued,{issuerCurrent:{...f.issuerCurrent,role:'employee'}}),denial);
  assert.throws(()=>claim(f,issued,{target:{...f.target,role:'office'}}),denial);
  assert.throws(()=>claim(f,issued,{target:{...f.target,authDisabled:true}}),denial);
  const claimed=claim(f,issued).nextRecord;
  assert.throws(()=>confirm(f,claimed,{issuerCurrent:{...f.issuerCurrent,authDisabled:true}}),denial);
  assert.throws(()=>confirm(f,claimed,{target:{...withPhone(f),role:'admin'}}),denial);
});

test('expiry, revocation, and factor mismatch fail closed', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  assert.throws(()=>claim(f,issued,{now:issued.expiresAt}),denial);
  const claimed=claim(f,issued).nextRecord;
  assert.throws(()=>confirm(f,claimed,{now:issued.expiresAt}),denial);
  assert.throws(()=>confirm(f,claimed,{target:withPhone(f,NOW+5)}),denial);
  assert.throws(()=>confirm(f,claimed,{target:{...withPhone(f),enrolledFactors:[...withPhone(f).enrolledFactors,...withPhone(f).enrolledFactors]}}),denial);
  assert.throws(()=>confirm(f,claimed,{claimFingerprint:'c'.repeat(64)}),denial);
  const revoked=policy.revokeInvitation({invitation:claimed,
    issuer:{...f.issuer,ageSeconds:105},issuerCurrent:f.issuerCurrent,now:NOW+15});
  assert.equal(revoked.decision,'REVOKE');
  assert.equal(revoked.expectedVersion,2);
  assert.throws(()=>confirm(f,revoked.nextRecord),denial);
  assert.throws(()=>claim(f,revoked.nextRecord),denial);
  assert.equal(policy.revokeInvitation({invitation:revoked.nextRecord,
    issuer:{...f.issuer,ageSeconds:106},issuerCurrent:f.issuerCurrent,now:NOW+16}).decision,'OBSERVE_ONLY');
});

test('revocation requires a current authorized Admin and monotonic chronology', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  const actor={...f.issuer,ageSeconds:105};
  const args={invitation:issued,issuer:actor,issuerCurrent:f.issuerCurrent,now:NOW+15};
  assert.throws(()=>policy.revokeInvitation({...args,issuerCurrent:undefined}),denial);
  assert.throws(()=>policy.revokeInvitation({...args,issuerCurrent:{...f.issuerCurrent,uid:'other-admin'}}),denial);
  assert.throws(()=>policy.revokeInvitation({...args,issuerCurrent:{...f.issuerCurrent,role:'employee'}}),denial);
  assert.throws(()=>policy.revokeInvitation({...args,issuerCurrent:{...f.issuerCurrent,authDisabled:true}}),denial);
  assert.throws(()=>policy.revokeInvitation({...args,issuerCurrent:{...f.issuerCurrent,emailVerified:false}}),denial);
  const claimed=claim(f,issued).nextRecord;
  assert.throws(()=>policy.revokeInvitation({...args,invitation:claimed,now:NOW+9,
    issuer:{...f.issuer,ageSeconds:99}}),denial);
  const revoked=policy.revokeInvitation({...args,invitation:claimed}).nextRecord;
  assert.throws(()=>policy.revokeInvitation({...args,invitation:{...revoked,revokedAt:NOW+9}}),denial);
});

test('completed replay is observation-only and cannot change factor binding', () => {
  const f=fixture();const confirmed=confirm(f).nextRecord;
  assert.equal(confirm(f,confirmed).decision,'OBSERVE_ONLY');
  assert.equal(claim(f,confirmed,{target:withPhone(f),provenance:undefined}).decision,'OBSERVE_ONLY');
  assert.throws(()=>confirm(f,confirmed,{target:{...withPhone(f),enrolledFactors:[{...withPhone(f).enrolledFactors[0],uid:'replacement'}]}}),denial);
  assert.throws(()=>claim(f,confirmed,{target:withPhone(f),targetSession:{...f.targetSession,sessionFingerprint:'c'.repeat(64)}}),denial);
});

test('one CAS winner prevents two simultaneous claims', () => {
  const f=fixture();const issued=issue(f).nextRecord;
  const first=claim(f,issued);
  const second=claim(f,issued,{targetSession:{...f.targetSession,sessionFingerprint:'c'.repeat(64)}});
  assert.equal(first.expectedVersion,second.expectedVersion);
  let stored=issued;
  const cas=(candidate)=>{
    if (stored.version!==candidate.expectedVersion) return false;
    stored=candidate.nextRecord;return true;
  };
  assert.equal(cas(first),true);
  assert.equal(cas(second),false);
  assert.equal(stored.claim.sessionFingerprint,FINGERPRINT);
});
