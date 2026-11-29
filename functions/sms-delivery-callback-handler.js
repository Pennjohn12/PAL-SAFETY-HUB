'use strict';

const {decideDeliveryTransition, parseCallbackInput} = require('./sms-delivery-callback-policy');

const FAILURE_FEATURES = new Set(['new-hire-intake', 'orientation-only']);

function boundedFailureFeature(value) {
  return typeof value === 'string' && FAILURE_FEATURES.has(value) ? value : 'text-delivery';
}

function headerValue(request, name) {
  if (typeof request.get === 'function') return request.get(name) || '';
  const headers = request.headers || {};
  return headers[name.toLowerCase()] || headers[name] || '';
}

function sendFixed(response, status, body = '') {
  response.status(status).send(body);
}

function createSmsDeliveryCallbackHandler({
  expectedAccountSid,
  callbackBaseUrl,
  authToken,
  validateProviderSignature,
  transact,
  recordFailure,
  serverTimestamp
}) {
  if (typeof validateProviderSignature !== 'function' || typeof transact !== 'function'
      || typeof recordFailure !== 'function' || typeof serverTimestamp !== 'function') {
    throw new TypeError('SMS_CALLBACK_DEPENDENCY_INVALID');
  }
  return async function smsDeliveryCallback(request, response) {
    if (request.method !== 'POST') return sendFixed(response, 405, 'Method not allowed');
    const callback = parseCallbackInput({
      query: request.query,
      body: request.body,
      signature: headerValue(request, 'X-Twilio-Signature'),
      expectedAccountSid,
      callbackBaseUrl
    });
    if (!callback || typeof authToken !== 'string' || authToken.length < 1 || authToken.length > 512) {
      return sendFixed(response, 403, 'Invalid callback');
    }

    let signatureValid = false;
    try {
      signatureValid = validateProviderSignature(authToken, callback.signature, callback.url, callback.params) === true;
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) return sendFixed(response, 403, 'Invalid callback');

    let committed;
    try {
      committed = await transact(callback.logId, currentRow => {
        const decision = decideDeliveryTransition({row: currentRow, callback});
        if (decision.kind !== 'apply') return {decision};
        const timestamp = serverTimestamp();
        return {
          decision,
          patch: {
            status: decision.status,
            providerId: callback.messageSid,
            errorCode: decision.errorCode,
            ...(decision.status === 'delivered' ? {deliveredAt: timestamp} : {}),
            updatedAt: timestamp
          }
        };
      });
    } catch {
      return sendFixed(response, 500, 'Callback unavailable');
    }
    if (!committed || !committed.decision) return sendFixed(response, 500, 'Callback unavailable');
    if (committed.decision.kind === 'deny') return sendFixed(response, 403, 'Invalid callback');

    if (committed.decision.kind === 'apply' && committed.decision.recordFailure) {
      try {
        await recordFailure({
          service: 'sms',
          feature: boundedFailureFeature(committed.feature),
          code: committed.decision.errorCode || committed.decision.status,
          message: `Twilio reported ${committed.decision.status}.`
        });
      } catch {
        // Delivery state is authoritative; operational failure reporting remains best effort.
      }
    }
    return sendFixed(response, 204);
  };
}

module.exports = Object.freeze({boundedFailureFeature, createSmsDeliveryCallbackHandler});
