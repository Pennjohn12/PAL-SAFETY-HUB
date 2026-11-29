'use strict';

const BINDING_KEYS = Object.freeze(['operationId', 'requestFingerprint', 'subjectUid', 'stage']);
const OPERATION_KEYS = Object.freeze(['operationId', 'requestFingerprint', 'subjectUid', 'subjectRole',
  'action', 'status', 'stage', 'oldFactorUid', 'beforeFactors', 'afterAddFactors', 'finalFactors', 'expiresAt']);
const EVIDENCE_KEYS = Object.freeze(['uid', 'email', 'role', 'factorType', 'factorUid', 'authTime', 'ageSeconds']);

function deny() {
  const error = new Error('Privileged factor subject session denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function uid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny();
  return value;
}
function id(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function factors(values, nullable = false) {
  if (nullable && values === null) return null;
  if (!Array.isArray(values) || values.length < 1 || values.length > 20) deny();
  const result = values.map(value => {
    exactKeys(value, ['uid', 'factorId']);
    return Object.freeze({ uid: uid(value.uid),
      factorId: ['phone', 'totp'].includes(value.factorId) ? value.factorId : deny() });
  });
  if (result.some((value, index) => index > 0 && result[index - 1].uid >= value.uid)) deny();
  return Object.freeze(result);
}
function sameFactors(left, right) {
  return left.length === right.length && left.every((value, index) =>
    value.uid === right[index].uid && value.factorId === right[index].factorId);
}
function exactBinding(value) {
  exactKeys(value, BINDING_KEYS);
  if (id(value.operationId) !== value.requestFingerprint || !['after-add', 'after-remove'].includes(value.stage)) deny();
  return Object.freeze({ operationId: value.operationId, requestFingerprint: value.requestFingerprint,
    subjectUid: uid(value.subjectUid), stage: value.stage });
}
function exactOperation(value) {
  exactKeys(value, OPERATION_KEYS);
  if (id(value.operationId) !== value.requestFingerprint || value.status !== 'pending'
      || !['admin', 'office'].includes(value.subjectRole)
      || !['enroll', 'replace', 'remove'].includes(value.action)
      || !Number.isSafeInteger(value.expiresAt) || value.expiresAt < 1) deny();
  const beforeFactors = factors(value.beforeFactors);
  const afterAddFactors = factors(value.afterAddFactors, true);
  const finalFactors = factors(value.finalFactors);
  if (value.oldFactorUid !== '') uid(value.oldFactorUid);
  const oldPresent = value.oldFactorUid !== '' && beforeFactors.some(factor => factor.uid === value.oldFactorUid);
  if (value.action === 'enroll') {
    if (value.oldFactorUid !== '' || afterAddFactors === null || afterAddFactors.length !== beforeFactors.length + 1
        || !beforeFactors.every(factor => afterAddFactors.some(item => item.uid === factor.uid && item.factorId === factor.factorId))
        || !sameFactors(afterAddFactors, finalFactors)) deny();
  } else if (value.action === 'remove') {
    if (!oldPresent || afterAddFactors !== null
        || !sameFactors(finalFactors, beforeFactors.filter(factor => factor.uid !== value.oldFactorUid))) deny();
  } else if (!oldPresent || afterAddFactors === null || afterAddFactors.length !== beforeFactors.length + 1
      || !beforeFactors.every(factor => afterAddFactors.some(item => item.uid === factor.uid && item.factorId === factor.factorId))
      || !sameFactors(finalFactors, afterAddFactors.filter(factor => factor.uid !== value.oldFactorUid))) deny();
  return Object.freeze({ ...value, subjectUid: uid(value.subjectUid), beforeFactors, afterAddFactors, finalFactors });
}
function expectedOperationStage(operation, receiptStage) {
  if (receiptStage === 'after-add' && ['enroll', 'replace'].includes(operation.action)) return 'awaiting-add';
  if (receiptStage === 'after-remove' && operation.action === 'remove') return 'awaiting-remove';
  if (receiptStage === 'after-remove' && operation.action === 'replace') return 'after-add-confirmed';
  deny();
}

function createPrivilegedFactorSubjectSessionProvider({ authPolicy, readOperation, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!authPolicy || typeof authPolicy.requireFreshMfa !== 'function'
      || typeof readOperation !== 'function' || typeof now !== 'function') deny();
  return Object.freeze({
    verify: async (subjectSession, expected) => {
      try {
        const binding = exactBinding(expected);
        const evidence = exactKeys(await authPolicy.requireFreshMfa(subjectSession), EVIDENCE_KEYS);
        uid(evidence.uid); uid(evidence.factorUid);
        if (!['admin', 'office'].includes(evidence.role) || !['phone', 'totp'].includes(evidence.factorType)
            || !Number.isSafeInteger(evidence.authTime) || evidence.authTime < 1
            || !Number.isSafeInteger(evidence.ageSeconds) || evidence.ageSeconds < 0 || evidence.ageSeconds > 300) deny();
        const operation = exactOperation(await readOperation(binding.operationId));
        const current = now();
        if (!Number.isSafeInteger(current) || current < 1 || current > operation.expiresAt
            || operation.operationId !== binding.operationId
            || operation.requestFingerprint !== binding.requestFingerprint
            || operation.subjectUid !== binding.subjectUid || evidence.uid !== binding.subjectUid
            || operation.subjectRole !== evidence.role
            || operation.stage !== expectedOperationStage(operation, binding.stage)
            || !operation.beforeFactors.some(factor => factor.uid === evidence.factorUid
              && factor.factorId === evidence.factorType)) deny();
        return binding;
      } catch { deny(); }
    }
  });
}

module.exports = { createPrivilegedFactorSubjectSessionProvider };
