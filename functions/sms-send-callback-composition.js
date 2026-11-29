'use strict';

const {parseCallbackInput} = require('./sms-delivery-callback-policy');
const {boundedFailureFeature} = require('./sms-delivery-callback-handler');
const {
  createSmsSendCallbackReconciler,
  normalizeSmsSendBinding
} = require('./sms-send-callback-reconciliation');

function headerValue(request, name) {
  if (typeof request?.get === 'function') return request.get(name) || '';
  return request?.headers?.[name.toLowerCase()] || request?.headers?.[name] || '';
}

function sendFixed(response, status, body = '') {
  response.status(status).send(body);
}

function createSmsSendCallbackComposition({
  transact,
  serverTimestamp,
  invokeProvider,
  validateProviderSignature,
  authToken,
  expectedAccountSid,
  callbackBaseUrl,
  recordFailure
}) {
  if (typeof invokeProvider !== 'function' || typeof validateProviderSignature !== 'function'
      || typeof recordFailure !== 'function' || typeof authToken !== 'string'
      || authToken.length < 1 || authToken.length > 512) {
    throw new TypeError('SMS_SEND_CALLBACK_COMPOSITION_DEPENDENCY_INVALID');
  }
  const reconciler = createSmsSendCallbackReconciler({transact, serverTimestamp});

  async function reportCommittedFailure(result) {
    const decision = result?.decision;
    if (!decision?.recordFailure || (decision.kind !== 'apply' && decision.kind !== 'bind')) return;
    try {
      await recordFailure({
        service: 'sms',
        feature: boundedFailureFeature(result.feature),
        code: decision.errorCode || decision.status,
        message: `Twilio reported ${decision.status}.`
      });
    } catch {
      // Delivery state remains authoritative; reporting is deliberately best effort.
    }
  }

  return Object.freeze({
    async dispatch(logId, binding) {
      const bindingSnapshot = normalizeSmsSendBinding(binding);
      if (!bindingSnapshot) {
        return Object.freeze({kind: 'reconcile', automaticRetry: false, decision: 'deny'});
      }
      let claim;
      try {
        claim = await reconciler.claim(logId, bindingSnapshot);
      } catch {
        return Object.freeze({kind: 'unavailable', automaticRetry: false, decision: 'claim-failed'});
      }
      if (claim?.decision?.kind !== 'invoke') {
        return Object.freeze({kind: 'reconcile', automaticRetry: false, decision: claim?.decision?.kind || 'deny'});
      }
      let providerResponse;
      try {
        providerResponse = await invokeProvider(Object.freeze({
          logId,
          providerAccountSid: bindingSnapshot.providerAccountSid,
          sendAttemptId: bindingSnapshot.sendAttemptId
        }));
      } catch {
        return Object.freeze({kind: 'ambiguous', automaticRetry: false});
      }
      let accepted;
      try {
        accepted = await reconciler.acceptProviderResponse(logId, bindingSnapshot, providerResponse);
      } catch {
        return Object.freeze({kind: 'ambiguous', automaticRetry: false, decision: 'persistence-failed'});
      }
      await reportCommittedFailure(accepted);
      return Object.freeze({
        kind: accepted?.decision?.kind === 'bind' || accepted?.decision?.kind === 'replay'
          ? 'accepted'
          : 'reconcile',
        automaticRetry: false,
        decision: accepted?.decision?.kind || 'deny'
      });
    },

    async callback(request, response) {
      if (request?.method !== 'POST') return sendFixed(response, 405, 'Method not allowed');
      const parsed = parseCallbackInput({
        query: request.query,
        body: request.body,
        signature: headerValue(request, 'X-Twilio-Signature'),
        expectedAccountSid,
        callbackBaseUrl
      });
      if (!parsed) return sendFixed(response, 403, 'Invalid callback');
      let signatureValid = false;
      try {
        signatureValid = validateProviderSignature(authToken, parsed.signature, parsed.url, parsed.params) === true;
      } catch {
        signatureValid = false;
      }
      if (!signatureValid) return sendFixed(response, 403, 'Invalid callback');

      let result;
      try {
        result = await reconciler.acceptCallback(parsed.logId, parsed);
      } catch {
        return sendFixed(response, 500, 'Callback unavailable');
      }
      if (!result?.decision || result.decision.kind === 'deny') {
        return sendFixed(response, result?.decision ? 403 : 500, result?.decision ? 'Invalid callback' : 'Callback unavailable');
      }
      await reportCommittedFailure(result);
      return sendFixed(response, 204);
    }
  });
}

module.exports = Object.freeze({createSmsSendCallbackComposition});
