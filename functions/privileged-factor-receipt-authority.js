'use strict';

const crypto = require('node:crypto');
const { exactReceiptEnvelope } = require('./privileged-factor-receipt');

const ISSUE_KEYS = Object.freeze([
  'operationId', 'requestFingerprint', 'subjectUid', 'stage', 'subjectSession'
]);
const EXPECTED_KEYS = Object.freeze([
  'operationId', 'requestFingerprint', 'subjectUid', 'stage'
]);
const STAGES = Object.freeze(['after-add', 'after-remove']);

function deny() {
  const error = new Error('Privileged factor receipt authority denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function exactBinding(value) {
  exactKeys(value, EXPECTED_KEYS);
  if (typeof value.operationId !== 'string' || !/^[a-f0-9]{64}$/.test(value.operationId)
      || value.requestFingerprint !== value.operationId
      || typeof value.subjectUid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value.subjectUid)
      || !STAGES.includes(value.stage)) deny();
  return Object.freeze({ ...value });
}
function payload(receipt, random) {
  return JSON.stringify(['PAL_PRIVILEGED_FACTOR_RECEIPT_V1', receipt.operationId,
    receipt.requestFingerprint, receipt.subjectUid, receipt.stage,
    receipt.issuedAt, receipt.expiresAt, random.toString('base64url')]);
}
function createPrivilegedFactorReceiptAuthority({ key, subjectSessionVerifier,
  now = () => Math.floor(Date.now() / 1000), randomBytes = crypto.randomBytes, lifetimeSeconds = 120 } = {}) {
  if (!Buffer.isBuffer(key) || key.length !== 32
      || !subjectSessionVerifier || typeof subjectSessionVerifier.verify !== 'function'
      || typeof now !== 'function' || typeof randomBytes !== 'function'
      || !Number.isSafeInteger(lifetimeSeconds) || lifetimeSeconds < 30 || lifetimeSeconds > 300) deny();
  const signingKey = Buffer.from(key);

  function sign(receipt, random) {
    return crypto.createHmac('sha256', signingKey).update(payload(receipt, random)).digest();
  }

  return Object.freeze({
    issue: async input => {
      try {
        exactKeys(input, ISSUE_KEYS);
        const binding = exactBinding({ operationId: input.operationId,
          requestFingerprint: input.requestFingerprint, subjectUid: input.subjectUid, stage: input.stage });
        const verified = exactBinding(await subjectSessionVerifier.verify(input.subjectSession, binding));
        if (Object.keys(binding).some(name => verified[name] !== binding[name])) deny();
        const issuedAt = now();
        if (!Number.isSafeInteger(issuedAt) || issuedAt < 0
            || issuedAt > Number.MAX_SAFE_INTEGER - lifetimeSeconds) deny();
        const expiresAt = issuedAt + lifetimeSeconds;
        const random = randomBytes(16);
        if (!Buffer.isBuffer(random) || random.length !== 16) deny();
        const unsigned = { ...binding, issuedAt, expiresAt };
        const nonce = random.toString('base64url') + sign(unsigned, random).toString('base64url');
        return exactReceiptEnvelope({ ...unsigned, nonce }, {
          operationId: binding.operationId, subjectUid: binding.subjectUid, allowedStages: [binding.stage]
        });
      } catch { deny(); }
    },
    verify: async (receipt, expected) => {
      try {
        const binding = exactBinding(expected);
        const value = exactReceiptEnvelope(receipt, {
          operationId: binding.operationId, subjectUid: binding.subjectUid, allowedStages: [binding.stage]
        });
        if (value.requestFingerprint !== binding.requestFingerprint) deny();
        const current = now();
        if (!Number.isSafeInteger(current) || current < value.issuedAt || current > value.expiresAt
            || value.nonce.length !== 65) deny();
        const random = Buffer.from(value.nonce.slice(0, 22), 'base64url');
        const supplied = Buffer.from(value.nonce.slice(22), 'base64url');
        if (random.length !== 16 || supplied.length !== 32) deny();
        const expectedMac = sign(value, random);
        if (!crypto.timingSafeEqual(supplied, expectedMac)) deny();
        return true;
      } catch { deny(); }
    }
  });
}

module.exports = { createPrivilegedFactorReceiptAuthority };
