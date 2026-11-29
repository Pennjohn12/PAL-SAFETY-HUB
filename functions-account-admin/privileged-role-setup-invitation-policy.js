'use strict';

// Pure, unwired policy. Inputs must be projected from current trusted server reads.
const crypto = require('crypto');
const VERSION = 'P9_ROLE_SETUP_INVITE_V1';
const MAX_LIFETIME = 900;
const MAX_FRESH = 300;
const ROLES = new Set(['admin', 'office']);
const UID = /^[A-Za-z0-9:_-]{1,128}$/;
const HEX = /^[a-f0-9]{64}$/;
const KEY = /^[A-Za-z0-9_-]{12,120}$/;

function deny() { const error = new Error('Privileged role setup invitation denied.');
  error.code = 'permission-denied'; throw error; }
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function uid(value) { if (typeof value !== 'string' || !UID.test(value)) deny(); return value; }
function hex(value) { if (typeof value !== 'string' || !HEX.test(value)) deny(); return value; }
function epoch(value) { if (!Number.isSafeInteger(value) || value < 1) deny(); return value; }
function email(value) {
  if (typeof value !== 'string' || value.length < 3 || value.length > 254
    || value !== value.trim() || value !== value.toLowerCase() || /\s/.test(value)) deny();
  const parts = value.split('@');
  if (parts.length !== 2 || !parts[0] || parts[0].length > 64 || !parts[1]
    || !/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1])) deny();
  return value;
}
function hash(parts) { return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex'); }
function invitationId(issuerUid, targetUid, key) {
  return hash([VERSION,'invitation',uid(issuerUid),uid(targetUid),key]);
}
function fingerprint(issuerUid, target, intendedRole, key, provenanceId) {
  return hash([VERSION,'intent',issuerUid,target.uid,target.email,target.authCreatedAt,
    intendedRole,key,provenanceId]);
}
function issuer(value, now) {
  exact(value,['uid','email','role','factorType','factorUid','authTime','ageSeconds']);
  uid(value.uid);email(value.email);uid(value.factorUid);epoch(value.authTime);
  if (value.role !== 'admin' || value.factorType !== 'phone'
    || !Number.isSafeInteger(value.ageSeconds) || value.ageSeconds < 0
    || value.ageSeconds > MAX_FRESH || value.authTime > now + 30
    || Math.max(0,now-value.authTime) !== value.ageSeconds) deny();
  return value;
}
function currentIssuer(value, issuerUid) {
  exact(value,['uid','role','accessLevel','accountState','profileDisabled',
    'authDisabled','emailVerified']);
  uid(value.uid);
  if (value.uid !== issuerUid || value.role !== 'admin'
    || value.accessLevel !== 'admin' || value.accountState !== 'active'
    || value.profileDisabled !== false || value.authDisabled !== false
    || value.emailVerified !== true) deny();
}
function target(value, {zeroFactors=false,onePhone=false}={}) {
  exact(value,['uid','email','role','accessLevel','accountState','profileDisabled',
    'authUid','authEmail','authDisabled','emailVerified','authCreatedAt','enrolledFactors']);
  uid(value.uid);uid(value.authUid);email(value.email);email(value.authEmail);
  epoch(value.authCreatedAt);
  if (value.uid !== value.authUid || value.email !== value.authEmail
    || value.role !== 'employee' || value.accessLevel !== 'employee'
    || value.accountState !== 'active' || value.profileDisabled !== false
    || value.authDisabled !== false || value.emailVerified !== true
    || !Array.isArray(value.enrolledFactors)) deny();
  if (zeroFactors && value.enrolledFactors.length !== 0) deny();
  if (onePhone) {
    if (value.enrolledFactors.length !== 1) deny();
    const factor = exact(value.enrolledFactors[0],['uid','factorId','enrolledAt']);
    uid(factor.uid);epoch(factor.enrolledAt);
    if (factor.factorId !== 'phone') deny();
  }
  return value;
}
function provenance(value, targetValue) {
  exact(value,['uid','authCreatedAt','markerId','neverEnrolled']);
  uid(value.uid);epoch(value.authCreatedAt);hex(value.markerId);
  if (value.uid !== targetValue.uid || value.authCreatedAt !== targetValue.authCreatedAt
    || value.neverEnrolled !== true) deny();
  return value;
}
function session(value, targetValue, now) {
  exact(value,['uid','email','emailVerified','authTime','issuedAt','revoked',
    'secondFactor','sessionFingerprint']);
  uid(value.uid);email(value.email);epoch(value.authTime);epoch(value.issuedAt);
  hex(value.sessionFingerprint);
  if (value.uid !== targetValue.uid || value.email !== targetValue.email
    || value.emailVerified !== true || value.revoked !== false || value.secondFactor !== false
    || value.issuedAt < value.authTime || value.issuedAt > now + 30
    || value.authTime > now + 30 || now-value.authTime > MAX_FRESH) deny();
  return value;
}
function record(value) {
  exact(value,['schemaVersion','invitationId','requestFingerprint','issuerUid','targetUid',
    'targetEmail','targetAuthCreatedAt','intendedRole','idempotencyKey','provenanceId',
    'createdAt','expiresAt','status','version','claim','factor','revokedAt']);
  uid(value.issuerUid);uid(value.targetUid);email(value.targetEmail);
  epoch(value.targetAuthCreatedAt);epoch(value.createdAt);epoch(value.expiresAt);
  hex(value.invitationId);hex(value.requestFingerprint);hex(value.provenanceId);
  if (value.schemaVersion !== VERSION || !ROLES.has(value.intendedRole)
    || typeof value.idempotencyKey !== 'string' || !KEY.test(value.idempotencyKey)
    || value.expiresAt <= value.createdAt || value.expiresAt-value.createdAt > MAX_LIFETIME
    || value.invitationId !== invitationId(value.issuerUid,value.targetUid,value.idempotencyKey)
    || value.requestFingerprint !== fingerprint(value.issuerUid,{
      uid:value.targetUid,email:value.targetEmail,authCreatedAt:value.targetAuthCreatedAt
    },value.intendedRole,value.idempotencyKey,value.provenanceId)) deny();
  if (value.claim !== null) {
    exact(value.claim,['sessionFingerprint','claimedAt']);
    hex(value.claim.sessionFingerprint);epoch(value.claim.claimedAt);
    if (value.claim.claimedAt < value.createdAt || value.claim.claimedAt >= value.expiresAt) deny();
  }
  if (value.factor !== null) {
    exact(value.factor,['uid','factorId','enrolledAt']);
    uid(value.factor.uid);epoch(value.factor.enrolledAt);
    if (value.factor.factorId !== 'phone' || !value.claim
      || value.factor.enrolledAt < value.claim.claimedAt
      || value.factor.enrolledAt >= value.expiresAt) deny();
  }
  const shape = value.status === 'issued' && value.version === 1
    && value.claim === null && value.factor === null && value.revokedAt === null
    || value.status === 'claimed' && value.version === 2
      && value.claim !== null && value.factor === null && value.revokedAt === null
    || value.status === 'factor-confirmed' && value.version === 3
      && value.claim !== null && value.factor !== null && value.revokedAt === null
    || value.status === 'revoked' && [2,3].includes(value.version)
      && value.factor === null && Number.isSafeInteger(value.revokedAt)
      && value.revokedAt >= value.createdAt && value.revokedAt < value.expiresAt
      && (value.claim === null || value.revokedAt >= value.claim.claimedAt)
      && (value.version === 2 ? value.claim === null : value.claim !== null);
  if (!shape) deny();
  return value;
}
function boundTarget(value, current) {
  target(current);
  if (current.uid !== value.targetUid || current.email !== value.targetEmail
    || current.authCreatedAt !== value.targetAuthCreatedAt) deny();
}
function event(value, transition, actorUid, now, nextVersion) {
  return Object.freeze({schemaVersion:VERSION,invitationId:value.invitationId,
    eventId:`${value.invitationId}_${nextVersion}`,transition,actorUid,occurredAt:now,
    version:nextVersion});
}
function observation(value) {
  return Object.freeze({decision:'OBSERVE_ONLY',status:value.status,
    invitationId:value.invitationId,expectedVersion:value.version,nextRecord:null,event:null});
}
function decision(value, transition, actorUid, now, changes) {
  const next=Object.freeze({...value,...changes,version:value.version+1});
  record(next);
  return Object.freeze({decision:transition,status:next.status,invitationId:value.invitationId,
    expectedVersion:value.version,nextRecord:next,
    event:event(value,transition,actorUid,now,next.version)});
}

function issueInvitation({issuer:actor,issuerCurrent:issuerState,target:current,
  provenance:proof,intendedRole,
  idempotencyKey,existing=null,now}={}) {
  epoch(now);issuer(actor,now);currentIssuer(issuerState,actor.uid);target(current);
  if (!ROLES.has(intendedRole) || typeof idempotencyKey !== 'string' || !KEY.test(idempotencyKey)) deny();
  const id=invitationId(actor.uid,current.uid,idempotencyKey);
  if (existing !== null) {
    record(existing);
    boundTarget(existing,current);
    if (existing.invitationId !== id || existing.intendedRole !== intendedRole) deny();
    if (proof !== undefined) {
      provenance(proof,current);
      if (proof.markerId !== existing.provenanceId) deny();
    } else if (!['factor-confirmed','revoked'].includes(existing.status)) deny();
    return observation(existing);
  }
  target(current,{zeroFactors:true});provenance(proof,current);
  const requestFingerprint=fingerprint(actor.uid,current,intendedRole,idempotencyKey,proof.markerId);
  const created=Object.freeze({schemaVersion:VERSION,invitationId:id,requestFingerprint,
    issuerUid:actor.uid,targetUid:current.uid,targetEmail:current.email,
    targetAuthCreatedAt:current.authCreatedAt,intendedRole,idempotencyKey,
    provenanceId:proof.markerId,createdAt:now,expiresAt:now+MAX_LIFETIME,
    status:'issued',version:1,claim:null,factor:null,revokedAt:null});
  record(created);
  return Object.freeze({decision:'CREATE',status:'issued',invitationId:id,
    expectedVersion:0,nextRecord:created,event:event(created,'CREATE',actor.uid,now,1)});
}
function claimInvitation({invitation,issuerCurrent:issuerState,target:current,
  provenance:proof,targetSession,now}={}) {
  epoch(now);const value=record(invitation);boundTarget(value,current);
  currentIssuer(issuerState,value.issuerUid);
  if (value.status === 'factor-confirmed') {
    hex(targetSession?.sessionFingerprint);
    if (value.claim.sessionFingerprint !== targetSession.sessionFingerprint) deny();
    target(current,{onePhone:true});
    if (current.enrolledFactors[0].uid !== value.factor.uid
      || current.enrolledFactors[0].enrolledAt !== value.factor.enrolledAt) deny();
    return observation(value);
  }
  target(current,{zeroFactors:true});provenance(proof,current);
  if (proof.markerId !== value.provenanceId) deny();
  session(targetSession,current,now);
  if (value.status === 'claimed' && value.claim.sessionFingerprint === targetSession.sessionFingerprint)
    return observation(value);
  if (value.status !== 'issued' || now < value.createdAt || now >= value.expiresAt) deny();
  return decision(value,'CLAIM',current.uid,now,{status:'claimed',
    claim:Object.freeze({sessionFingerprint:targetSession.sessionFingerprint,claimedAt:now})});
}
function confirmInvitation({invitation,issuerCurrent:issuerState,target:current,claimFingerprint,now}={}) {
  epoch(now);const value=record(invitation);boundTarget(value,current);
  currentIssuer(issuerState,value.issuerUid);
  hex(claimFingerprint);
  if (value.claim?.sessionFingerprint !== claimFingerprint) deny();
  if (value.status === 'factor-confirmed') {
    target(current,{onePhone:true});
    const factor=current.enrolledFactors[0];
    if (factor.uid !== value.factor.uid || factor.enrolledAt !== value.factor.enrolledAt) deny();
    return observation(value);
  }
  if (value.status !== 'claimed' || now < value.claim.claimedAt || now >= value.expiresAt) deny();
  target(current,{onePhone:true});
  const factor=current.enrolledFactors[0];
  if (factor.enrolledAt < value.claim.claimedAt || factor.enrolledAt > now + 30) deny();
  return decision(value,'FACTOR_CONFIRM',current.uid,now,{status:'factor-confirmed',
    factor:Object.freeze({uid:factor.uid,factorId:'phone',enrolledAt:factor.enrolledAt})});
}
function revokeInvitation({invitation,issuer:actor,issuerCurrent:issuerState,now}={}) {
  epoch(now);issuer(actor,now);currentIssuer(issuerState,actor.uid);
  const value=record(invitation);
  if (value.status === 'revoked') return observation(value);
  if (!['issued','claimed'].includes(value.status) || now < value.createdAt || now >= value.expiresAt) deny();
  if (value.claim !== null && now < value.claim.claimedAt) deny();
  return decision(value,'REVOKE',actor.uid,now,{status:'revoked',revokedAt:now});
}

module.exports={VERSION,MAX_LIFETIME,validateInvitationRecord:record,
  issueInvitation,claimInvitation,confirmInvitation,revokeInvitation};
