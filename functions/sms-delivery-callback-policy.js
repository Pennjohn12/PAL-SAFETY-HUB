'use strict';

const crypto = require('node:crypto');

const STATUS_RANK = Object.freeze({
  submitting: 0,
  accepted: 1,
  scheduled: 1,
  queued: 2,
  sending: 3,
  sent: 4,
  delivered: 5,
  undelivered: 5,
  failed: 5
});
const TERMINAL_STATUSES = new Set(['delivered', 'undelivered', 'failed']);
const FAILURE_STATUSES = new Set(['undelivered', 'failed']);
const ACCOUNT_SID = /^AC[0-9a-fA-F]{32}$/;
const MESSAGE_SID = /^SM[0-9a-fA-F]{32}$/;
const CALLBACK_SIGNATURE = /^[A-Za-z0-9+/]{20,124}={0,2}$/;
const LOG_ID = /^[A-Za-z0-9_-]{1,160}$/;
const CALLBACK_TOKEN = /^[0-9a-f]{64}$/;
const PARAMETER_NAME = /^[A-Za-z][A-Za-z0-9_]{0,79}$/;

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function normalizeTwilioForm(body) {
  if (!isPlainObject(body)) return null;
  const entries = Object.entries(body);
  if (entries.length < 1 || entries.length > 64) return null;
  const normalized = Object.create(null);
  let totalLength = 0;
  for (const [name, value] of entries) {
    if (!PARAMETER_NAME.test(name) || typeof value !== 'string' || value.length > 4096) return null;
    totalLength += name.length + value.length;
    if (totalLength > 32768) return null;
    normalized[name] = value;
  }
  return normalized;
}

function parseCallbackInput({query, body, signature, expectedAccountSid, callbackBaseUrl}) {
  if (!isPlainObject(query) || Object.keys(query).sort().join(',') !== 'logId,token') return null;
  const logId = query.logId;
  const token = query.token;
  if (typeof logId !== 'string' || !LOG_ID.test(logId) || typeof token !== 'string' || !CALLBACK_TOKEN.test(token)) return null;
  if (typeof expectedAccountSid !== 'string' || !ACCOUNT_SID.test(expectedAccountSid)) return null;
  if (typeof signature !== 'string' || !CALLBACK_SIGNATURE.test(signature)) return null;
  if (typeof callbackBaseUrl !== 'string' || callbackBaseUrl.length > 500) return null;

  let url;
  try {
    url = new URL(callbackBaseUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return null;
  url.searchParams.set('logId', logId);
  url.searchParams.set('token', token);

  const params = normalizeTwilioForm(body);
  if (!params || params.AccountSid !== expectedAccountSid || !ACCOUNT_SID.test(params.AccountSid)) return null;
  const messageSid = params.MessageSid;
  if (typeof messageSid !== 'string' || !MESSAGE_SID.test(messageSid)) return null;
  if (params.SmsSid !== undefined && params.SmsSid !== messageSid) return null;
  const messageStatus = String(params.MessageStatus || '').toLowerCase();
  const smsStatus = String(params.SmsStatus || '').toLowerCase();
  if (messageStatus && smsStatus && messageStatus !== smsStatus) return null;
  const status = messageStatus || smsStatus;
  if (!Object.hasOwn(STATUS_RANK, status) || status === 'submitting') return null;
  const errorCode = params.ErrorCode === undefined || params.ErrorCode === '' ? '' : params.ErrorCode;
  if (errorCode && !/^\d{1,10}$/.test(errorCode)) return null;

  return Object.freeze({
    logId,
    token,
    signature,
    url: url.toString(),
    params: Object.freeze({...params}),
    accountSid: params.AccountSid,
    messageSid,
    status,
    errorCode
  });
}

function tokenMatches(storedHash, token) {
  if (typeof storedHash !== 'string' || !/^[0-9a-f]{64}$/.test(storedHash)) return false;
  const actualHash = crypto.createHash('sha256').update(token, 'utf8').digest('hex');
  return crypto.timingSafeEqual(Buffer.from(storedHash, 'hex'), Buffer.from(actualHash, 'hex'));
}

function decideDeliveryTransition({row, callback}) {
  if (!isPlainObject(row) || !callback || !tokenMatches(row.callbackTokenHash, callback.token)) {
    return Object.freeze({kind: 'deny', reason: 'CALLBACK_AUTH'});
  }
  if (row.providerAccountSid !== callback.accountSid) {
    return Object.freeze({kind: 'deny', reason: 'ACCOUNT_MISMATCH'});
  }
  if (typeof row.providerId !== 'string' || !MESSAGE_SID.test(row.providerId) || row.providerId !== callback.messageSid) {
    return Object.freeze({kind: 'deny', reason: 'MESSAGE_MISMATCH'});
  }
  const currentStatus = typeof row.status === 'string' ? row.status.toLowerCase() : '';
  if (!Object.hasOwn(STATUS_RANK, currentStatus)) {
    return Object.freeze({kind: 'deny', reason: 'STATE_INVALID'});
  }
  if (currentStatus === callback.status) {
    return Object.freeze({kind: 'replay', status: currentStatus});
  }
  if (TERMINAL_STATUSES.has(currentStatus) || STATUS_RANK[callback.status] <= STATUS_RANK[currentStatus]) {
    return Object.freeze({kind: 'stale', status: currentStatus});
  }
  return Object.freeze({
    kind: 'apply',
    previousStatus: currentStatus,
    status: callback.status,
    errorCode: callback.errorCode,
    recordFailure: FAILURE_STATUSES.has(callback.status)
  });
}

module.exports = Object.freeze({
  FAILURE_STATUSES,
  STATUS_RANK,
  TERMINAL_STATUSES,
  decideDeliveryTransition,
  normalizeTwilioForm,
  parseCallbackInput,
  tokenMatches
});
