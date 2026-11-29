'use strict';

const { validatePrivilegedFactorRecoveryOperation } =
  require('./privileged-factor-recovery-proof-issuer');

const CAPABILITY_SCHEMA = 'P9_RECOVERY_CAPABILITY_V1';
const EVIDENCE_KEYS = Object.freeze(['uid', 'email', 'role', 'factorType', 'factorUid', 'authTime', 'ageSeconds']);

function deny() { const error = new Error('Privileged factor recovery invocation denied.');
  error.code = 'permission-denied'; throw error; }
function exact(value, names) { if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== [...names].sort().join('|')) deny(); return value; }
function uid(value) { if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny(); return value; }
function oid(value) { if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny(); return value; }
function opaque(value) { if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{22,96}$/.test(value)) deny(); return value; }
function epoch(value) { if (!Number.isSafeInteger(value) || value < 1) deny(); return value; }
function timeNow(now) { try { return epoch(now()); } catch { deny(); } }
function evidence(value) { exact(value, EVIDENCE_KEYS); uid(value.uid); uid(value.factorUid);
  if (typeof value.email !== 'string' || value.email.length < 3 || value.email.length > 254
      || !['admin','office'].includes(value.role) || !['phone','totp'].includes(value.factorType)
      || !Number.isSafeInteger(value.authTime) || value.authTime < 1
      || !Number.isSafeInteger(value.ageSeconds) || value.ageSeconds < 0) deny(); return value; }
function freshEvidence(value,current) { const verified=evidence(value);
  if(verified.authTime>current+30||current-verified.authTime>300||verified.ageSeconds>300
      ||Math.abs(verified.ageSeconds-Math.max(0,current-verified.authTime))>30)deny();return verified; }
function capability(value, operation, current) {
  exact(value, ['schemaVersion','capabilityId','operationId','requestFingerprint','subjectUid','action',
    'issuedAt','expiresAt','state','consumedAt']);
  if (value.schemaVersion !== CAPABILITY_SCHEMA || opaque(value.capabilityId) !== value.capabilityId
      || value.operationId !== operation.operationId || value.requestFingerprint !== operation.operationId
      || value.subjectUid !== operation.subjectUid || value.action !== operation.action
      || !['available','consumed'].includes(value.state)) deny();
  if(value.state==='available'?value.consumedAt!==null
      :(!Number.isSafeInteger(value.consumedAt)||value.consumedAt<value.issuedAt||value.consumedAt>value.expiresAt))deny();
  epoch(value.issuedAt); epoch(value.expiresAt);
  if (value.issuedAt < operation.createdAt || value.expiresAt > operation.expiresAt
      || value.expiresAt <= value.issuedAt || value.expiresAt - value.issuedAt > 300
      || current < value.issuedAt || current > value.expiresAt) deny();
  return value;
}
function validatePrivilegedFactorRecoveryCapability(value, operationWrapper, now) {
  try { const operation = validatePrivilegedFactorRecoveryOperation(operationWrapper, value?.operationId);
    capability(value, operation, timeNow(now)); return Object.freeze({ ...value }); } catch { deny(); }
}
function authorizePrivilegedFactorSurvivingSession({ session, operationWrapper, recoveryCapability, now } = {}) {
  try {
    const operation = validatePrivilegedFactorRecoveryOperation(operationWrapper, recoveryCapability?.operationId);
    const current = timeNow(now); capability(recoveryCapability, operation, current);
    exact(session, ['uid','email','authDisabled','emailVerified','profileRole','profileAccessLevel',
      'profileAccountState','profileDisabled','authTime','tokensValidAfterTime']);
    if (operation.action !== 'lost-factor-recovery' || uid(session.uid) !== operation.subjectUid
        || typeof session.email !== 'string'
        || session.email.length < 3 || session.email.length > 254 || session.authDisabled !== false
        || session.emailVerified !== true || session.profileRole !== operation.subjectRole
        || session.profileAccessLevel !== operation.subjectRole
        || session.profileAccountState !== 'factor-recovery-pending' || session.profileDisabled !== true
        || !Number.isSafeInteger(session.authTime) || session.authTime < 1
        || !Number.isSafeInteger(session.tokensValidAfterTime) || session.tokensValidAfterTime < 0
        || session.authTime < session.tokensValidAfterTime || session.authTime > current + 30) deny();
    return Object.freeze({ operationId: operation.operationId, requestFingerprint: operation.operationId,
      subjectUid: operation.subjectUid, action: operation.action, capabilityId: recoveryCapability.capabilityId });
  } catch { deny(); }
}
function authorizePrivilegedFactorOfflineVerifier({ verifierEvidence, operationWrapper, now } = {}) {
  try {
    const operation = validatePrivilegedFactorRecoveryOperation(operationWrapper,
      operationWrapper?.operation?.operationId);
    const current = timeNow(now); const verified = freshEvidence(verifierEvidence,current);
    if (operation.action !== 'emergency-recovery' || verified.uid === operation.subjectUid
        || operation.approverUids.includes(verified.uid) || verified.uid === 'pal-recovery-code-v1') deny();
    return Object.freeze({ operationId: operation.operationId, requestFingerprint: operation.operationId,
      subjectUid: operation.subjectUid, action: operation.action, kind: 'offline-identity',
      verifierUid: verified.uid });
  } catch { deny(); }
}
function createPrivilegedFactorRecoveryRotationInvocation({ authPolicy, readSubjectState, rateLimiter,
  providerWorkflow, now = () => Math.floor(Date.now()/1000) } = {}) {
  if (!authPolicy || typeof authPolicy.requireFreshMfa !== 'function' || typeof readSubjectState !== 'function'
      || !rateLimiter || typeof rateLimiter.consume !== 'function' || !providerWorkflow
      || typeof providerWorkflow.rotateRecoveryCodes !== 'function' || typeof now !== 'function') deny();
  return Object.freeze({ rotateRecoveryCodes: async request => { try {
    if (!request || typeof request !== 'object') deny(); exact(request.data, []);
    const current=timeNow(now);const actor=freshEvidence(await authPolicy.requireFreshMfa(request),current);
    const state=exact(await readSubjectState(actor.uid),['uid','email','role','accessLevel','accountState',
      'disabled','factorOperationLock']);
    if(uid(state.uid)!==actor.uid||state.email!==actor.email||state.role!==actor.role
        ||state.accessLevel!==actor.role||state.accountState!=='active'||state.disabled!==false
        ||state.factorOperationLock!==null)deny();
    const limited=exact(await rateLimiter.consume(Object.freeze({subjectUid:actor.uid,
      action:'rotate-recovery-codes',limit:3,windowSeconds:3600})),['allowed','remaining','resetAt']);
    if(limited.allowed!==true||!Number.isSafeInteger(limited.remaining)||limited.remaining<0||limited.remaining>2
        ||!Number.isSafeInteger(limited.resetAt)||limited.resetAt<current||limited.resetAt>current+3600)deny();
    const result=exact(await providerWorkflow.rotateRecoveryCodes({subjectUid:actor.uid}),
      ['generation','recoveryCodes']);
    if(!Number.isSafeInteger(result.generation)||result.generation<1||!Array.isArray(result.recoveryCodes)
        ||result.recoveryCodes.length!==10||new Set(result.recoveryCodes).size!==10
        ||result.recoveryCodes.some(code=>typeof code!=='string'
          ||!/^P9R1-[A-Za-z0-9_-]{16}-[A-Za-z0-9_-]{43}$/.test(code)))deny();
    return Object.freeze({generation:result.generation,recoveryCodes:Object.freeze([...result.recoveryCodes])});
  } catch { deny(); } } });
}

module.exports={CAPABILITY_SCHEMA,validatePrivilegedFactorRecoveryCapability,
  authorizePrivilegedFactorSurvivingSession,authorizePrivilegedFactorOfflineVerifier,
  createPrivilegedFactorRecoveryRotationInvocation};
