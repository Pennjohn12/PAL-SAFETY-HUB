'use strict';

function createSmsDeliveryCallbackTransactionAdapter({db}) {
  if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function') {
    throw new TypeError('SMS_CALLBACK_TRANSACTION_DEPENDENCY_INVALID');
  }
  const logs = db.collection('integrationSmsLogs');
  return async function transactSmsDeliveryCallback(logId, decide) {
    if (typeof logId !== 'string' || !/^[A-Za-z0-9_-]{1,160}$/.test(logId) || typeof decide !== 'function') {
      throw new TypeError('SMS_CALLBACK_TRANSACTION_INPUT_INVALID');
    }
    const ref = logs.doc(logId);
    return db.runTransaction(async transaction => {
      const snap = await transaction.get(ref);
      const row = snap.exists ? snap.data() : null;
      const result = await decide(row);
      if (!result || !result.decision) throw new Error('SMS_CALLBACK_TRANSACTION_RESULT_INVALID');
      if (result.patch) transaction.set(ref, result.patch, {merge: true});
      return {decision: result.decision, feature: row?.feature};
    });
  };
}

module.exports = Object.freeze({createSmsDeliveryCallbackTransactionAdapter});
