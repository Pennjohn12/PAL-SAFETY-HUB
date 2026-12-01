'use strict';

// Resend 4.8 returns transport/parse failures as application_error. Only these
// explicit request rejections release a reservation; uncertain sends keep it.
const REJECTED_REQUESTS = new Set([
  'missing_required_field', 'invalid_access', 'invalid_parameter', 'invalid_region',
  'rate_limit_exceeded', 'missing_api_key', 'invalid_api_Key', 'invalid_from_address',
  'validation_error', 'not_found', 'method_not_allowed'
]);

function createEmailUsageAccounting({ db, serverTimestamp, makeError }) {
  function count(value) {
    const result = value === undefined ? 0 : value;
    if (!Number.isSafeInteger(result) || result < 0) {
      throw makeError('failed-precondition', 'Email usage needs review before sending.');
    }
    return result;
  }

  async function reserve(usageId, recipientCount) {
    if (!/^pal-\d{4}-(0[1-9]|1[0-2])$/.test(usageId)
        || !Number.isSafeInteger(recipientCount) || recipientCount < 1 || recipientCount > 25) {
      throw makeError('invalid-argument', 'Invalid email usage request.');
    }
    const usageRef = db.collection('usage').doc(usageId);
    const reservationRef = usageRef.collection('emailReservations').doc();
    return db.runTransaction(async transaction => {
      const settings = await transaction.get(db.collection('integrationSettings').doc('pal'));
      const usage = await transaction.get(usageRef);
      const configured = Number(settings.data()?.emailMonthlyLimit || 3000);
      const monthlyLimit = Number.isFinite(configured) && configured > 0 ? configured : 3000;
      const sent = count(usage.data()?.emailSent);
      const reserved = count(usage.data()?.emailReserved);
      const total = sent + reserved + recipientCount;
      if (!Number.isSafeInteger(total)) {
        throw makeError('failed-precondition', 'Email usage needs review before sending.');
      }
      if (total > monthlyLimit) {
        throw makeError('resource-exhausted', 'Monthly email limit reached.');
      }
      transaction.set(usageRef, {
        month: usageId, emailReserved: reserved + recipientCount, emailMonthlyLimit: monthlyLimit,
        updatedAt: serverTimestamp()
      }, { merge: true });
      transaction.create(reservationRef, {
        recipientCount, state: 'reserved', createdAt: serverTimestamp()
      });
      return { usageId, usageRef, reservationRef, recipientCount };
    });
  }

  async function settle(reservation, state, providerId = '') {
    const { usageRef, reservationRef, recipientCount } = reservation;
    await db.runTransaction(async transaction => {
      const receipt = await transaction.get(reservationRef);
      const usage = await transaction.get(usageRef);
      const row = receipt.data();
      if (!receipt.exists || row.recipientCount !== recipientCount) {
        throw makeError('failed-precondition', 'Email reservation needs review.');
      }
      // Transaction callback retries must not apply the accounting twice.
      if (row.state === state && (row.providerId || '') === providerId) return;
      if (row.state !== 'reserved') {
        throw makeError('failed-precondition', 'Email reservation outcome conflicts.');
      }
      const sent = count(usage.data()?.emailSent);
      const reserved = count(usage.data()?.emailReserved);
      if (!usage.exists || reserved < recipientCount
          || (state === 'accepted' && !Number.isSafeInteger(sent + recipientCount))) {
        throw makeError('failed-precondition', 'Email reservation accounting needs review.');
      }
      if (state !== 'uncertain') {
        transaction.set(usageRef, {
          emailReserved: reserved - recipientCount,
          emailSent: state === 'accepted' ? sent + recipientCount : sent,
          updatedAt: serverTimestamp()
        }, { merge: true });
      }
      transaction.update(reservationRef, { state, providerId, updatedAt: serverTimestamp() });
    });
  }

  async function send({ usageId, recipientCount, dispatch }) {
    if (typeof dispatch !== 'function') {
      throw makeError('invalid-argument', 'Email dispatch is required.');
    }
    let reservation;
    try {
      reservation = await reserve(usageId, recipientCount);
    } catch (error) {
      if (['invalid-argument', 'failed-precondition', 'resource-exhausted'].includes(error?.code)) throw error;
      throw makeError('internal', 'Email reservation could not be confirmed. No send was attempted; review accounting before retrying.');
    }
    let result;
    // Provider calls are deliberately outside database transactions: a transaction
    // may retry its callback. Never retry the email here or refund a lost response.
    try { result = await dispatch(); } catch { result = null; }
    const id = result?.data?.id;
    const accepted = result?.error === null && typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id);
    const rejected = result?.data === null && REJECTED_REQUESTS.has(result?.error?.name);
    const state = accepted ? 'accepted' : rejected ? 'rejected' : 'uncertain';
    try {
      await settle(reservation, state, accepted ? id : '');
    } catch {
      throw makeError('internal', accepted
        ? 'The email provider accepted this send, but accounting needs review. Do not resend.'
        : 'Email accounting needs review. Do not resend until its outcome is checked.');
    }
    if (state === 'rejected') {
      throw makeError('failed-precondition', 'The email provider rejected this request. No email allowance was used.');
    }
    if (state === 'uncertain') {
      throw makeError('internal', 'The email outcome is uncertain. Allowance remains reserved; check the outcome before resending.');
    }
    return { result, usageId };
  }

  return Object.freeze({ send });
}

module.exports = { createEmailUsageAccounting };
