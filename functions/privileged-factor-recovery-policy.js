'use strict';

const { createHash } = require('node:crypto');

const ACTIONS = Object.freeze(['enroll', 'replace', 'remove', 'lost-factor-recovery', 'emergency-recovery']);
const SUPPORTED_FACTORS = new Set(['phone', 'totp']);
const PRIVILEGED_ROLES = new Set(['office', 'admin']);
const MAX_FRESH_SECONDS = 300;
const OPERATION_TTL_SECONDS = 900;
const MAX_ATTEMPTS = 5;
const POLICY_VERSION = 'P9_FACTOR_RECOVERY_V1';

function deny() {
  const error = new Error('Privileged factor change denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function exactUid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny();
  return value;
}
function exactOperationId(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function exactKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{16,96}$/.test(value)) deny();
  return value;
}
function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) deny();
  return value;
}
function exactFactor(value) {
  exactKeys(value, ['uid', 'factorId']);
  exactUid(value.uid);
  if (!SUPPORTED_FACTORS.has(value.factorId)) deny();
  return Object.freeze({ uid: value.uid, factorId: value.factorId });
}
function exactFactors(value, allowEmpty = false) {
  if (!Array.isArray(value) || value.length > 20 || (!allowEmpty && value.length === 0)) deny();
  const result = value.map(exactFactor);
  for (let index = 1; index < result.length; index += 1) {
    if (result[index - 1].uid >= result[index].uid) deny();
  }
  return Object.freeze(result);
}
function sameFactors(left, right) {
  return left.length === right.length && left.every((item, index) =>
    item.uid === right[index].uid && item.factorId === right[index].factorId);
}
function addFactor(factors, factor) {
  if (factors.some(item => item.uid === factor.uid)) deny();
  return Object.freeze([...factors, factor].sort((a, b) => a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0));
}
function removeFactor(factors, uid) {
  if (!factors.some(item => item.uid === uid)) deny();
  return Object.freeze(factors.filter(item => item.uid !== uid));
}
function exactLock(value) {
  if (value === null) return null;
  exactKeys(value, ['operationId', 'version']);
  return Object.freeze({ operationId: exactOperationId(value.operationId), version: integer(value.version, 1, 999999) });
}
function exactPrincipal(value, roles) {
  exactKeys(value, ['uid', 'authUid', 'role', 'accessLevel', 'accountState', 'profileDisabled', 'authDisabled',
    'emailVerified', 'authAgeSeconds', 'sessionRevoked', 'sessionFactor', 'currentEnrollments']);
  const uid = exactUid(value.uid);
  if (exactUid(value.authUid) !== uid || !roles.has(value.role) || value.accessLevel !== value.role
      || value.accountState !== 'active' || value.profileDisabled !== false || value.authDisabled !== false
      || value.emailVerified !== true || value.sessionRevoked !== false
      || integer(value.authAgeSeconds, 0, MAX_FRESH_SECONDS) > MAX_FRESH_SECONDS) deny();
  const factor = exactFactor(value.sessionFactor);
  const factors = exactFactors(value.currentEnrollments);
  if (!factors.some(item => item.uid === factor.uid && item.factorId === factor.factorId)) deny();
  return Object.freeze({ uid, role: value.role, factors });
}
function exactSubject(value) {
  exactKeys(value, ['uid', 'authUid', 'role', 'accessLevel', 'accountState', 'profileDisabled', 'authDisabled',
    'emailVerified', 'currentEnrollments', 'operationLock']);
  const uid = exactUid(value.uid);
  if (exactUid(value.authUid) !== uid || !PRIVILEGED_ROLES.has(value.role) || value.accessLevel !== value.role
      || value.emailVerified !== true || typeof value.profileDisabled !== 'boolean' || typeof value.authDisabled !== 'boolean') deny();
  if (!['active', 'factor-recovery-pending', 'factor-recovery-complete'].includes(value.accountState)) deny();
  return Object.freeze({ uid, role: value.role, accessLevel: value.accessLevel, state: value.accountState, profileDisabled: value.profileDisabled,
    authDisabled: value.authDisabled, factors: exactFactors(value.currentEnrollments), lock: exactLock(value.operationLock) });
}
function exactRequest(value) {
  exactKeys(value, ['operationId', 'idempotencyKey', 'oldFactorUid', 'newFactor']);
  return Object.freeze({ operationId: exactOperationId(value.operationId), idempotencyKey: exactKey(value.idempotencyKey),
    oldFactorUid: value.oldFactorUid === '' ? '' : exactUid(value.oldFactorUid),
    newFactor: value.newFactor === null ? null : exactFactor(value.newFactor) });
}
function derivePrivilegedFactorOperationId(value) {
  exactKeys(value, ['subjectUid', 'subjectRole', 'subjectAccessLevel', 'action', 'oldFactorUid', 'newFactor',
    'beforeFactors', 'idempotencyKey']);
  const subjectUid = exactUid(value.subjectUid);
  if (!PRIVILEGED_ROLES.has(value.subjectRole) || value.subjectAccessLevel !== value.subjectRole
      || !ACTIONS.includes(value.action)) deny();
  const request = exactRequest({ operationId: '0'.repeat(64), idempotencyKey: value.idempotencyKey,
    oldFactorUid: value.oldFactorUid, newFactor: value.newFactor });
  const beforeFactors = exactFactors(value.beforeFactors);
  const canonical = [POLICY_VERSION, subjectUid, value.subjectRole, value.subjectAccessLevel, value.action,
    request.oldFactorUid, request.newFactor, beforeFactors, request.idempotencyKey];
  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}
function expectedFinal(action, before, request) {
  if (action === 'enroll') {
    if (request.oldFactorUid !== '' || request.newFactor === null) deny();
    return addFactor(before, request.newFactor);
  }
  if (action === 'remove') {
    if (request.oldFactorUid === '' || request.newFactor !== null) deny();
    return removeFactor(before, request.oldFactorUid);
  }
  if (request.oldFactorUid === '' || request.newFactor === null || request.oldFactorUid === request.newFactor.uid) deny();
  return addFactor(removeFactor(before, request.oldFactorUid), request.newFactor);
}
function exactApproval(value, operationId, subjectUid, action, now) {
  exactKeys(value, ['admin', 'operationId', 'requestFingerprint', 'subjectUid', 'action', 'approvedAt']);
  if (exactOperationId(value.operationId) !== operationId || value.requestFingerprint !== operationId
      || exactUid(value.subjectUid) !== subjectUid || value.action !== action) deny();
  const admin = exactPrincipal(value.admin, new Set(['admin']));
  const approvedAt = integer(value.approvedAt, 0, now);
  if (now - approvedAt > MAX_FRESH_SECONDS || admin.uid === subjectUid) deny();
  return Object.freeze({ uid: admin.uid, approvedAt });
}
function exactApprovals(values, recovery, request, subjectUid, action, now) {
  if (!Array.isArray(values) || values.length !== (recovery ? 2 : 0)) deny();
  if (!recovery) return Object.freeze([]);
  const result = values.map(item => exactApproval(item, request.operationId, subjectUid, action, now));
  if (result[0].uid >= result[1].uid) deny();
  return Object.freeze(result);
}
function exactPreparedAudit(value, operation, approverUids) {
  exactKeys(value, ['policyVersion', 'operationId', 'requestFingerprint', 'subjectUid', 'subjectRole', 'action',
    'createdBy', 'approverUids', 'createdAt']);
  if (value.policyVersion !== POLICY_VERSION || value.operationId !== operation.operationId
      || value.requestFingerprint !== operation.requestFingerprint || value.subjectUid !== operation.subjectUid
      || value.subjectRole !== operation.subjectRole
      || value.action !== operation.action || value.createdBy !== operation.createdBy
      || value.createdAt !== operation.createdAt || !Array.isArray(value.approverUids)
      || value.approverUids.join('|') !== approverUids.join('|')) deny();
  return Object.freeze({ ...value, approverUids: Object.freeze([...value.approverUids]) });
}
function exactOperation(value) {
  exactKeys(value, ['policyVersion', 'operationId', 'requestFingerprint', 'idempotencyKey', 'subjectUid',
    'subjectRole', 'subjectAccessLevel', 'action', 'status', 'version', 'oldFactorUid',
    'newFactor', 'beforeFactors', 'approverUids', 'createdBy', 'createdAt', 'expiresAt', 'attempts', 'maxAttempts',
    'revokeRequired', 'result']);
  if (!ACTIONS.includes(value.action) || !['pending', 'complete'].includes(value.status)) deny();
  const operation = { policyVersion: value.policyVersion, operationId: exactOperationId(value.operationId),
    requestFingerprint: exactOperationId(value.requestFingerprint), idempotencyKey: exactKey(value.idempotencyKey),
    subjectUid: exactUid(value.subjectUid), subjectRole: value.subjectRole, subjectAccessLevel: value.subjectAccessLevel,
    action: value.action, status: value.status,
    version: integer(value.version, 1, 999999), oldFactorUid: value.oldFactorUid === '' ? '' : exactUid(value.oldFactorUid),
    newFactor: value.newFactor === null ? null : exactFactor(value.newFactor), beforeFactors: exactFactors(value.beforeFactors),
    approverUids: value.approverUids, createdBy: exactUid(value.createdBy), createdAt: integer(value.createdAt, 0, 9999999999),
    expiresAt: integer(value.expiresAt, 0, 9999999999), attempts: integer(value.attempts, 1, MAX_ATTEMPTS),
    maxAttempts: value.maxAttempts, revokeRequired: value.revokeRequired, result: value.result };
  if (operation.policyVersion !== POLICY_VERSION || operation.requestFingerprint !== operation.operationId
      || !PRIVILEGED_ROLES.has(operation.subjectRole) || operation.subjectAccessLevel !== operation.subjectRole
      || !Array.isArray(operation.approverUids)) deny();
  operation.approverUids.forEach(exactUid);
  if (operation.approverUids.some((uid, index) => index > 0 && operation.approverUids[index - 1] >= uid)
      || operation.maxAttempts !== MAX_ATTEMPTS || operation.revokeRequired !== true
      || operation.expiresAt - operation.createdAt !== OPERATION_TTL_SECONDS) deny();
  return Object.freeze(operation);
}
function operationTemplate(action, subject, request, approvals, actorUid, now) {
  return Object.freeze({ policyVersion: POLICY_VERSION, operationId: request.operationId,
    requestFingerprint: request.operationId, idempotencyKey: request.idempotencyKey, subjectUid: subject.uid,
    subjectRole: subject.role, subjectAccessLevel: subject.accessLevel, action, status: 'pending', version: 1,
    oldFactorUid: request.oldFactorUid, newFactor: request.newFactor,
    beforeFactors: subject.factors, approverUids: Object.freeze(approvals.map(item => item.uid)), createdBy: actorUid,
    createdAt: now, expiresAt: now + OPERATION_TTL_SECONDS, attempts: 1, maxAttempts: MAX_ATTEMPTS,
    revokeRequired: true, result: null });
}
function auditTemplate(operation) {
  return Object.freeze({ policyVersion: POLICY_VERSION, operationId: operation.operationId,
    requestFingerprint: operation.requestFingerprint, subjectUid: operation.subjectUid, subjectRole: operation.subjectRole,
    action: operation.action,
    createdBy: operation.createdBy, approverUids: operation.approverUids, createdAt: operation.createdAt });
}
function attemptClaim(operationId, version, expectedAttempts, nextAttempt) {
  return Object.freeze({ operationId, version, expectedAttempts, nextAttempt });
}
function stepsFor(action, current, before, final, request, keepDeniedFirst, recoveryCompletion) {
  if (![before, final].some(state => sameFactors(current, state))) {
    if (!request.newFactor || !sameFactors(current, addFactor(before, request.newFactor))) deny();
  }
  const steps = [];
  if (keepDeniedFirst && sameFactors(current, before)) steps.push('deny-profile');
  if (request.newFactor && !current.some(item => item.uid === request.newFactor.uid)) steps.push('verify-and-add-new-factor');
  const afterAddition = request.newFactor && !current.some(item => item.uid === request.newFactor.uid)
    ? addFactor(current, request.newFactor) : current;
  if (request.oldFactorUid && afterAddition.some(item => item.uid === request.oldFactorUid)) steps.push('remove-old-factor');
  steps.push('revoke-sessions', recoveryCompletion ? 'complete-denied' : 'complete-operation');
  if (action === 'remove' && final.length === 0) deny();
  return Object.freeze(steps);
}

function authorizePrivilegedFactorChange(input) {
  try {
    exactKeys(input, ['mode', 'action', 'now', 'subject', 'actor', 'approvals', 'request', 'operation', 'audit']);
    if (!['new', 'resume'].includes(input.mode) || !ACTIONS.includes(input.action)) deny();
    const now = integer(input.now, 1, 9999999999);
    const subject = exactSubject(input.subject);
    const request = exactRequest(input.request);
    const isRecovery = ['lost-factor-recovery', 'emergency-recovery'].includes(input.action);
    const operation = input.mode === 'resume' ? exactOperation(input.operation) : null;
    const beforeFactors = operation ? operation.beforeFactors : subject.factors;
    const expectedOperationId = derivePrivilegedFactorOperationId({ subjectUid: subject.uid,
      subjectRole: subject.role, subjectAccessLevel: subject.accessLevel, action: input.action,
      oldFactorUid: request.oldFactorUid, newFactor: request.newFactor, beforeFactors,
      idempotencyKey: request.idempotencyKey });
    if (request.operationId !== expectedOperationId) deny();
    const approvals = exactApprovals(input.approvals, isRecovery, request, subject.uid, input.action, now);
    let actorUid;
    if (isRecovery) {
      if (input.actor !== null) deny();
      actorUid = approvals[0].uid;
    } else {
      const actor = exactPrincipal(input.actor, PRIVILEGED_ROLES);
      if (actor.uid !== subject.uid || input.approvals.length !== 0 || !sameFactors(actor.factors, subject.factors)) deny();
      actorUid = actor.uid;
    }

    if (input.mode === 'new') {
      if (input.operation !== null || input.audit !== null || subject.lock !== null || subject.state !== 'active'
          || subject.profileDisabled || subject.authDisabled) deny();
      const final = expectedFinal(input.action, subject.factors, request);
      if (final.length === 0) deny();
      const operation = operationTemplate(input.action, subject, request, approvals, actorUid, now);
      return Object.freeze({ allowed: true, duplicate: false, operation, audit: auditTemplate(operation),
        attemptClaim: attemptClaim(operation.operationId, operation.version, 0, 1),
        steps: stepsFor(input.action, subject.factors, subject.factors, final, request, isRecovery, isRecovery) });
    }

    const expectedApprovers = approvals.map(item => item.uid);
    if (operation.operationId !== request.operationId || operation.idempotencyKey !== request.idempotencyKey
        || operation.requestFingerprint !== expectedOperationId || operation.subjectUid !== subject.uid
        || operation.subjectRole !== subject.role || operation.subjectAccessLevel !== subject.accessLevel
        || operation.action !== input.action
        || operation.oldFactorUid !== request.oldFactorUid
        || JSON.stringify(operation.newFactor) !== JSON.stringify(request.newFactor)
        || operation.createdBy !== actorUid || operation.approverUids.join('|') !== expectedApprovers.join('|')) deny();
    exactPreparedAudit(input.audit, operation, expectedApprovers);
    const final = expectedFinal(input.action, operation.beforeFactors, request);
    if (operation.status === 'complete') {
      exactKeys(operation.result, ['status', 'finalFactors', 'revoked', 'completedAt', 'attempt']);
      const resultFactors = exactFactors(operation.result.finalFactors);
      if (operation.result.status !== 'complete' || operation.result.revoked !== true
          || !sameFactors(resultFactors, final) || !sameFactors(subject.factors, final)
          || integer(operation.result.completedAt, operation.createdAt, operation.expiresAt) > now
          || integer(operation.result.attempt, 1, MAX_ATTEMPTS) !== operation.attempts
          || subject.lock !== null || subject.state !== (isRecovery ? 'factor-recovery-complete' : 'active')) deny();
      return Object.freeze({ allowed: true, duplicate: true, operation: null, audit: null,
        attemptClaim: null, steps: Object.freeze([]) });
    }
    if (now > operation.expiresAt || operation.attempts >= operation.maxAttempts || operation.result !== null
        || !subject.lock || subject.lock.operationId !== operation.operationId || subject.lock.version !== operation.version) deny();
    if (isRecovery) {
      if (subject.state !== 'factor-recovery-pending' || !subject.profileDisabled) deny();
    } else if (subject.state !== 'active' || subject.profileDisabled || subject.authDisabled) deny();
    return Object.freeze({ allowed: true, duplicate: false, operation: null, audit: null,
      nextAttempt: operation.attempts + 1,
      attemptClaim: attemptClaim(operation.operationId, operation.version, operation.attempts, operation.attempts + 1),
      steps: stepsFor(input.action, subject.factors, operation.beforeFactors, final, request, false, isRecovery) });
  } catch { deny(); }
}

module.exports = { ACTIONS, MAX_ATTEMPTS, MAX_FRESH_SECONDS, OPERATION_TTL_SECONDS, POLICY_VERSION,
  authorizePrivilegedFactorChange, derivePrivilegedFactorOperationId };
