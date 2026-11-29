'use strict';

const RECEIPT_KEYS = Object.freeze([
  'operationId', 'requestFingerprint', 'subjectUid', 'stage',
  'issuedAt', 'expiresAt', 'nonce'
]);

function deny() {
  const error = new Error('Privileged factor receipt denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactReceiptEnvelope(value, { operationId, subjectUid, allowedStages }) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...RECEIPT_KEYS].sort().join('|')
      || typeof operationId !== 'string' || !/^[a-f0-9]{64}$/.test(operationId)
      || typeof subjectUid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(subjectUid)
      || !Array.isArray(allowedStages) || allowedStages.length < 1
      || value.operationId !== operationId || value.requestFingerprint !== operationId
      || value.subjectUid !== subjectUid || !allowedStages.includes(value.stage)
      || !Number.isSafeInteger(value.issuedAt) || !Number.isSafeInteger(value.expiresAt)
      || value.expiresAt <= value.issuedAt || value.expiresAt - value.issuedAt > 300
      || typeof value.nonce !== 'string' || !/^[A-Za-z0-9_-]{22,96}$/.test(value.nonce)) deny();
  return Object.freeze({ ...value });
}

module.exports = { RECEIPT_KEYS, exactReceiptEnvelope };
