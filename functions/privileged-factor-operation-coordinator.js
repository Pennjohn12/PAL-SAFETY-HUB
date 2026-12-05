'use strict';

const { exactReceiptEnvelope } = require('./privileged-factor-receipt');
const ORDINARY = new Set(['enroll', 'replace', 'remove']);
const RECOVERY = new Set(['lost-factor-recovery', 'emergency-recovery']);

function deny() {
  const error = new Error('Privileged factor operation denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function exactId(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function factor(value) {
  exactKeys(value, ['uid', 'factorId']);
  if (typeof value.uid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value.uid)
      || !['phone', 'totp'].includes(value.factorId)) deny();
  return { uid: value.uid, factorId: value.factorId };
}
function factorsFromUser(user) {
  const values = user?.multiFactor?.enrolledFactors;
  if (!Array.isArray(values) || values.length < 1 || values.length > 20) deny();
  const result = values.map(value => factor({ uid: value.uid, factorId: value.factorId }))
    .sort((a, b) => a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0);
  if (result.some((item, index) => index > 0 && result[index - 1].uid === item.uid)) deny();
  return Object.freeze(result);
}
function sameFactors(left, right) {
  return left.length === right.length && left.every((item, index) =>
    item.uid === right[index].uid && item.factorId === right[index].factorId);
}
function exactFactors(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 20) deny();
  const result = values.map(factor);
  if (result.some((item, index) => index > 0 && result[index - 1].uid >= item.uid)) deny();
  return Object.freeze(result);
}
function expectedTransition(context) {
  if (context.action === 'enroll' && context.stage === 'awaiting-add') {
    return { receiptStage: 'after-add', nextStage: 'after-add-confirmed', expected: context.afterAddFactors };
  }
  if (context.action === 'remove' && context.stage === 'awaiting-remove') {
    return { receiptStage: 'after-remove', nextStage: 'after-remove-confirmed', expected: context.finalFactors };
  }
  if (context.action === 'replace' && context.stage === 'awaiting-add') {
    return { receiptStage: 'after-add', nextStage: 'after-add-confirmed', expected: context.afterAddFactors };
  }
  if (context.action === 'replace' && context.stage === 'after-add-confirmed') {
    return { receiptStage: 'after-remove', nextStage: 'after-remove-confirmed', expected: context.finalFactors };
  }
  return null;
}
function exactContext(value) {
  exactKeys(value, ['kind', 'status', 'action', 'subjectUid', 'operationId', 'requestFingerprint', 'attemptClaim',
    'stage', 'stageClaim', 'beforeFactors', 'afterAddFactors', 'finalFactors']);
  if (!['ordinary', 'recovery'].includes(value.kind) || !['pending', 'complete'].includes(value.status)
      || (value.kind === 'ordinary' ? !ORDINARY.has(value.action) : !RECOVERY.has(value.action))
      || value.operationId !== value.requestFingerprint) deny();
  exactId(value.operationId);
  if (typeof value.subjectUid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value.subjectUid)) deny();
  if (value.status === 'complete') {
    if (value.attemptClaim !== null || value.stageClaim !== null || value.stage !== 'complete') deny();
  } else {
    exactKeys(value.attemptClaim, ['operationId', 'version', 'expectedAttempts', 'nextAttempt']);
    if (value.attemptClaim.operationId !== value.operationId
        || !Number.isSafeInteger(value.attemptClaim.version) || value.attemptClaim.version < 1
        || !Number.isSafeInteger(value.attemptClaim.expectedAttempts)
        || value.attemptClaim.nextAttempt !== value.attemptClaim.expectedAttempts + 1
        || value.attemptClaim.nextAttempt < 1 || value.attemptClaim.nextAttempt > 5) deny();
  }
  const before = exactFactors(value.beforeFactors);
  const afterAdd = value.afterAddFactors === null ? null : exactFactors(value.afterAddFactors);
  const final = exactFactors(value.finalFactors);
  const context = { ...value, beforeFactors: before, afterAddFactors: afterAdd, finalFactors: final };
  if (context.status === 'pending' && context.kind === 'recovery') {
    if (context.stage !== 'mechanism-required' || context.stageClaim !== null) deny();
  } else if (context.status === 'pending') {
    if ((context.action === 'enroll' && (!sameFactors(afterAdd || [], final) || context.stage === 'after-remove-confirmed'))
        || (context.action === 'remove' && (afterAdd !== null || context.stage === 'after-add-confirmed'))
        || (context.action === 'replace' && afterAdd === null)) deny();
    const transition = expectedTransition(context);
    const finalConfirmed = (context.action === 'enroll' && context.stage === 'after-add-confirmed')
      || (['remove', 'replace'].includes(context.action) && context.stage === 'after-remove-confirmed');
    if (transition) {
      exactKeys(context.stageClaim, ['operationId', 'version', 'expectedStage', 'nextStage']);
      if (context.stageClaim.operationId !== context.operationId
          || context.stageClaim.version !== context.attemptClaim.version
          || context.stageClaim.expectedStage !== context.stage
          || context.stageClaim.nextStage !== transition.nextStage) deny();
    } else if (!finalConfirmed || context.stageClaim !== null) deny();
  }
  return Object.freeze(context);
}
function createPrivilegedFactorOperationCoordinator({ adapter, authApi, receiptVerifier, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!adapter || !authApi || typeof authApi.getUser !== 'function' || typeof authApi.revokeRefreshTokens !== 'function'
      || !receiptVerifier || typeof receiptVerifier.verify !== 'function' || typeof now !== 'function'
      || typeof adapter.prepare !== 'function' || typeof adapter.claimAttempt !== 'function'
      || typeof adapter.confirmStage !== 'function' || typeof adapter.complete !== 'function') deny();

  async function confirm(context, receipt, stage, expected) {
    exactReceiptEnvelope(receipt, {
      operationId: context.operationId, subjectUid: context.subjectUid, allowedStages: [stage]
    });
    const current = now();
    if (!Number.isSafeInteger(current) || current < receipt.issuedAt || current > receipt.expiresAt) deny();
    if (await receiptVerifier.verify(receipt, { operationId: context.operationId,
      requestFingerprint: context.requestFingerprint, subjectUid: context.subjectUid, stage }) !== true) deny();
    const inventory = factorsFromUser(await authApi.getUser(context.subjectUid));
    if (!sameFactors(inventory, expected)) deny();
    if (await adapter.confirmStage(context, context.stageClaim, stage, inventory) !== true) deny();
  }

  return Object.freeze({
    execute: async input => {
      try {
        const context = exactContext(await adapter.prepare(input));
        if (context.status === 'complete') return Object.freeze({ status: 'complete', duplicate: true });
        if (context.kind === 'recovery') {
          if (!RECOVERY.has(context.action)) deny();
          return Object.freeze({ status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
        }
        if (!ORDINARY.has(context.action)) deny();
        exactKeys(input, ['request', 'receipts']);
        if (!Array.isArray(input.receipts) || input.receipts.length > 1) deny();
        if (await adapter.claimAttempt(context, context.attemptClaim) !== true) deny();
        const transition = expectedTransition(context);
        if (transition) {
          if (!transition.expected || input.receipts.length !== 1) deny();
          await confirm(context, input.receipts[0], transition.receiptStage, transition.expected);
          if (context.action === 'replace' && transition.receiptStage === 'after-add') {
            return Object.freeze({ status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
          }
        } else {
          if (input.receipts.length !== 0) deny();
          const inventory = factorsFromUser(await authApi.getUser(context.subjectUid));
          if (!sameFactors(inventory, context.finalFactors)) deny();
        }
        await authApi.revokeRefreshTokens(context.subjectUid);
        const finalInventory = factorsFromUser(await authApi.getUser(context.subjectUid));
        if (!sameFactors(finalInventory, context.finalFactors)) deny();
        if (await adapter.complete(context, finalInventory) !== true) deny();
        return Object.freeze({ status: 'complete', duplicate: false });
      } catch { deny(); }
    }
  });
}

module.exports = { createPrivilegedFactorOperationCoordinator };
