'use strict';

const {
  STATUS_RANK,
  TERMINAL_STATUSES,
  decideDeliveryTransition,
  tokenMatches
} = require('./sms-delivery-callback-policy');

const ACCOUNT_SID = /^AC[0-9a-fA-F]{32}$/;
const MESSAGE_SID = /^SM[0-9a-fA-F]{32}$/;
const SEND_ATTEMPT_ID = /^[0-9a-f]{64}$/;
const RESPONSE_STATUSES = new Set(['accepted', 'scheduled', 'queued', 'sending', 'sent']);
const BINDING_KEYS = 'providerAccountSid,sendAttemptId';
const CALLBACK_KEYS = 'accountSid,errorCode,logId,messageSid,params,signature,status,token,url';
const RESPONSE_KEYS = 'accountSid,messageSid,status';

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactKeys(value, keys) {
  return isPlainObject(value) && Object.keys(value).sort().join(',') === keys;
}

function exactBinding(value) {
  if (!exactKeys(value, BINDING_KEYS)
      || typeof value.providerAccountSid !== 'string'
      || typeof value.sendAttemptId !== 'string'
      || !ACCOUNT_SID.test(value.providerAccountSid)
      || !SEND_ATTEMPT_ID.test(value.sendAttemptId)) return null;
  return Object.freeze({providerAccountSid: value.providerAccountSid, sendAttemptId: value.sendAttemptId});
}

function normalizeSmsSendBinding(value) {
  return exactBinding(value);
}

function exactResponse(value) {
  if (!exactKeys(value, RESPONSE_KEYS)
      || typeof value.accountSid !== 'string'
      || typeof value.messageSid !== 'string'
      || typeof value.status !== 'string'
      || !ACCOUNT_SID.test(value.accountSid)
      || !MESSAGE_SID.test(value.messageSid)
      || !RESPONSE_STATUSES.has(value.status)) return null;
  return Object.freeze({...value});
}

function exactCallback(value) {
  if (!exactKeys(value, CALLBACK_KEYS)
      || typeof value.logId !== 'string'
      || typeof value.token !== 'string'
      || typeof value.signature !== 'string'
      || typeof value.url !== 'string'
      || !isPlainObject(value.params)
      || typeof value.accountSid !== 'string'
      || typeof value.messageSid !== 'string'
      || typeof value.status !== 'string'
      || typeof value.errorCode !== 'string'
      || !/^[A-Za-z0-9_-]{1,160}$/.test(value.logId)
      || !/^[0-9a-f]{64}$/.test(value.token)
      || !ACCOUNT_SID.test(value.accountSid)
      || !MESSAGE_SID.test(value.messageSid)
      || !Object.hasOwn(STATUS_RANK, value.status)
      || value.status === 'submitting'
      || (value.errorCode && !/^\d{1,10}$/.test(value.errorCode))) return null;
  return value;
}

function createPreparedSmsBinding(input) {
  const binding = exactBinding(input);
  if (!binding) {
    throw new TypeError('SMS_SEND_BINDING_INVALID');
  }
  return Object.freeze({
    providerAccountSid: binding.providerAccountSid,
    providerId: '',
    sendAttemptId: binding.sendAttemptId,
    dispatchState: 'prepared',
    status: 'submitting',
    pendingProviderCallback: null
  });
}

function exactPendingCallback(value) {
  if (value === null) return null;
  if (!isPlainObject(value)
      || Object.keys(value).sort().join(',') !== 'accountSid,errorCode,messageSid,status'
      || typeof value.accountSid !== 'string'
      || typeof value.messageSid !== 'string'
      || typeof value.status !== 'string'
      || !ACCOUNT_SID.test(value.accountSid)
      || !MESSAGE_SID.test(value.messageSid)
      || !Object.hasOwn(STATUS_RANK, value.status)
      || value.status === 'submitting'
      || typeof value.errorCode !== 'string'
      || (value.errorCode && !/^\d{1,10}$/.test(value.errorCode))) return false;
  return Object.freeze({...value});
}

function decideProviderInvocation({row, providerAccountSid, sendAttemptId}) {
  if (!isPlainObject(row)
      || row.providerAccountSid !== providerAccountSid
      || row.sendAttemptId !== sendAttemptId
      || typeof providerAccountSid !== 'string'
      || typeof sendAttemptId !== 'string'
      || !ACCOUNT_SID.test(providerAccountSid)
      || !SEND_ATTEMPT_ID.test(sendAttemptId)
      || row.providerId !== ''
      || row.status !== 'submitting'
      || exactPendingCallback(row.pendingProviderCallback) === false) {
    return Object.freeze({kind: 'deny', reason: 'SEND_BINDING_INVALID'});
  }
  if (row.dispatchState === 'prepared' && row.pendingProviderCallback === null) {
    return Object.freeze({kind: 'invoke'});
  }
  if (row.dispatchState === 'in-flight') return Object.freeze({kind: 'reconcile'});
  return Object.freeze({kind: 'deny', reason: 'SEND_STATE_INVALID'});
}

function decideEarlyAwareCallback({row, callback}) {
  callback = exactCallback(callback);
  if (!isPlainObject(row) || !callback) return Object.freeze({kind: 'deny', reason: 'CALLBACK_AUTH'});
  if (typeof row.providerId === 'string' && MESSAGE_SID.test(row.providerId)) {
    if (row.dispatchState !== 'accepted' || typeof row.sendAttemptId !== 'string'
        || !SEND_ATTEMPT_ID.test(row.sendAttemptId)
        || row.pendingProviderCallback !== null) {
      return Object.freeze({kind: 'deny', reason: 'SEND_BINDING_INVALID'});
    }
    const decision = decideDeliveryTransition({row, callback});
    return decision.kind === 'apply'
      ? Object.freeze({...decision, messageSid: callback.messageSid})
      : decision;
  }
  if (row.providerId !== ''
      || row.dispatchState !== 'in-flight'
      || row.status !== 'submitting'
      || typeof row.sendAttemptId !== 'string'
      || !SEND_ATTEMPT_ID.test(row.sendAttemptId)
      || !tokenMatches(row.callbackTokenHash, callback.token)) {
    return Object.freeze({kind: 'deny', reason: 'CALLBACK_AUTH'});
  }
  if (row.providerAccountSid !== callback.accountSid) {
    return Object.freeze({kind: 'deny', reason: 'ACCOUNT_MISMATCH'});
  }
  const pending = exactPendingCallback(row.pendingProviderCallback);
  if (pending === false) return Object.freeze({kind: 'deny', reason: 'PENDING_CALLBACK_INVALID'});
  if (pending && (pending.accountSid !== row.providerAccountSid
      || pending.accountSid !== callback.accountSid
      || pending.messageSid !== callback.messageSid)) {
    return Object.freeze({kind: 'deny', reason: 'MESSAGE_MISMATCH'});
  }
  if (pending && pending.status === callback.status) {
    return Object.freeze({kind: 'early-replay', status: pending.status});
  }
  if (pending && (TERMINAL_STATUSES.has(pending.status)
      || STATUS_RANK[callback.status] <= STATUS_RANK[pending.status])) {
    return Object.freeze({kind: 'early-stale', status: pending.status});
  }
  return Object.freeze({
    kind: 'stage',
    pending: Object.freeze({
      accountSid: callback.accountSid,
      messageSid: callback.messageSid,
      status: callback.status,
      errorCode: callback.errorCode
    })
  });
}

function buildCallbackPatch(decision, timestamp) {
  if (!decision) return null;
  const pending = exactPendingCallback(decision.pending);
  if (decision.kind === 'stage' && pending) {
    return Object.freeze({pendingProviderCallback: pending, updatedAt: timestamp});
  }
  if (decision.kind === 'apply' && MESSAGE_SID.test(decision.messageSid || '')
      && Object.hasOwn(STATUS_RANK, decision.status) && decision.status !== 'submitting'
      && typeof decision.errorCode === 'string') {
    return Object.freeze({
      providerId: decision.messageSid,
      status: decision.status,
      errorCode: decision.errorCode,
      ...(decision.status === 'delivered' ? {deliveredAt: timestamp} : {}),
      updatedAt: timestamp
    });
  }
  return null;
}

function chooseReconciledStatus(responseStatus, pending) {
  if (!pending) return Object.freeze({status: responseStatus, errorCode: ''});
  if (STATUS_RANK[pending.status] >= STATUS_RANK[responseStatus]) {
    return Object.freeze({status: pending.status, errorCode: pending.errorCode});
  }
  return Object.freeze({status: responseStatus, errorCode: ''});
}

function decideProviderResponse({row, response, providerAccountSid, sendAttemptId}) {
  response = exactResponse(response);
  if (!isPlainObject(row) || !response
      || row.providerAccountSid !== providerAccountSid
      || response.accountSid !== providerAccountSid
      || row.sendAttemptId !== sendAttemptId
      || typeof providerAccountSid !== 'string'
      || typeof sendAttemptId !== 'string'
      || !ACCOUNT_SID.test(providerAccountSid)
      || !SEND_ATTEMPT_ID.test(sendAttemptId)) {
    return Object.freeze({kind: 'deny', reason: 'PROVIDER_RESPONSE_INVALID'});
  }
  const pending = exactPendingCallback(row.pendingProviderCallback);
  if (pending === false) return Object.freeze({kind: 'deny', reason: 'PENDING_CALLBACK_INVALID'});
  if (row.dispatchState === 'accepted') {
    if (row.providerId !== response.messageSid || pending
        || !Object.hasOwn(STATUS_RANK, row.status) || row.status === 'submitting') {
      return Object.freeze({kind: 'deny', reason: 'PROVIDER_BINDING_MISMATCH'});
    }
    return Object.freeze({kind: 'replay', status: row.status});
  }
  if (row.dispatchState !== 'in-flight' || row.providerId !== '' || row.status !== 'submitting') {
    return Object.freeze({kind: 'deny', reason: 'PROVIDER_BINDING_MISMATCH'});
  }
  if (pending && (pending.accountSid !== response.accountSid || pending.messageSid !== response.messageSid)) {
    return Object.freeze({kind: 'deny', reason: 'PROVIDER_BINDING_MISMATCH'});
  }
  const reconciled = chooseReconciledStatus(response.status, pending);
  return Object.freeze({
    kind: 'bind',
    messageSid: response.messageSid,
    status: reconciled.status,
    errorCode: reconciled.errorCode,
    terminal: TERMINAL_STATUSES.has(reconciled.status),
    recordFailure: reconciled.status === 'undelivered' || reconciled.status === 'failed'
  });
}

function createSmsSendCallbackReconciler({transact, serverTimestamp}) {
  if (typeof transact !== 'function' || typeof serverTimestamp !== 'function') {
    throw new TypeError('SMS_SEND_RECONCILIATION_DEPENDENCY_INVALID');
  }
  return Object.freeze({
    claim(logId, binding) {
      binding = exactBinding(binding);
      if (!binding) return Promise.resolve({decision: Object.freeze({kind: 'deny', reason: 'SEND_BINDING_INVALID'})});
      return transact(logId, row => {
        const decision = decideProviderInvocation({
          row,
          providerAccountSid: binding.providerAccountSid,
          sendAttemptId: binding.sendAttemptId
        });
        if (decision.kind !== 'invoke') return {decision};
        const timestamp = serverTimestamp();
        return {
          decision,
          patch: {dispatchState: 'in-flight', dispatchStartedAt: timestamp, updatedAt: timestamp}
        };
      });
    },
    acceptCallback(logId, callback) {
      callback = exactCallback(callback);
      if (!callback || logId !== callback.logId) {
        return Promise.resolve({decision: Object.freeze({kind: 'deny', reason: 'CALLBACK_RESOURCE_MISMATCH'})});
      }
      return transact(logId, row => {
        const decision = decideEarlyAwareCallback({row, callback});
        if (decision.kind !== 'stage' && decision.kind !== 'apply') return {decision};
        return {decision, patch: buildCallbackPatch(decision, serverTimestamp())};
      });
    },
    acceptProviderResponse(logId, binding, response) {
      binding = exactBinding(binding);
      response = exactResponse(response);
      if (!binding || !response) {
        return Promise.resolve({decision: Object.freeze({kind: 'deny', reason: 'PROVIDER_RESPONSE_INVALID'})});
      }
      return transact(logId, row => {
        const decision = decideProviderResponse({
          row,
          response,
          providerAccountSid: binding.providerAccountSid,
          sendAttemptId: binding.sendAttemptId
        });
        if (decision.kind !== 'bind') return {decision};
        const timestamp = serverTimestamp();
        return {
          decision,
          patch: {
            providerId: decision.messageSid,
            status: decision.status,
            errorCode: decision.errorCode,
            dispatchState: 'accepted',
            providerAcceptedAt: timestamp,
            pendingProviderCallback: null,
            ...(decision.terminal && decision.status === 'delivered' ? {deliveredAt: timestamp} : {}),
            updatedAt: timestamp
          }
        };
      });
    }
  });
}

module.exports = Object.freeze({
  RESPONSE_STATUSES,
  buildCallbackPatch,
  createPreparedSmsBinding,
  createSmsSendCallbackReconciler,
  decideEarlyAwareCallback,
  decideProviderInvocation,
  decideProviderResponse,
  exactPendingCallback,
  normalizeSmsSendBinding
});
