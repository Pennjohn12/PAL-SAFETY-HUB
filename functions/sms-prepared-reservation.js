'use strict';

// Local, server-only candidate. It is intentionally not imported by index.js.
// Creation is fail-closed unless the constructor receives the literal enabled mode.
const crypto = require('crypto');
const {exactPendingCallback}=require('./sms-send-callback-reconciliation');

const HEX32 = /^[0-9a-f]{32}$/;
const UID = /^[A-Za-z0-9:_-]{1,128}$/;
const SAFE_ID = /^[A-Za-z0-9_-]{1,160}$/;
const ACCOUNT_SID = /^AC[0-9a-fA-F]{32}$/;
const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;
const FEATURES = new Set(['new-hire-intake', 'orientation-only']);
const REQUEST_KEYS = ['actorUid', 'callbackBaseUrl', 'employeeName', 'feature', 'intakeId',
  'intakeUrl', 'messageBody', 'projectName', 'providerAccountSid', 'requestId',
  'templateVersion', 'to', 'usageId'];
const ROW_KEYS = ['actorUidHash', 'callbackBaseUrlHash', 'callbackTokenHash', 'callbackTokenKeyId',
  'destinationLast4', 'dispatchState', 'feature', 'intakeId', 'logId', 'payloadHash',
  'pendingProviderCallback', 'providerAccountSid', 'providerId', 'requestIdHash',
  'reservationActive', 'reservationId',
  'reservedAt', 'reservedUnits', 'schemaVersion', 'sendAttemptId', 'status', 'templateVersion',
  'usageId'];
const CLAIM_KEYS = ['actorUidHash', 'createdAt', 'logId', 'payloadHash', 'requestIdHash',
  'schemaVersion'];
const SCHEMA = 'PAL_SMS_PREPARED_V2';
const CLAIM_SCHEMA = 'PAL_SMS_REQUEST_CLAIM_V1';
const DELIVERY_STATUSES = new Set(['accepted', 'scheduled', 'queued', 'sending', 'sent',
  'delivered', 'undelivered', 'failed']);

function denial() {
  const error = new Error('SMS_PREPARATION_DENIED');
  error.code = 'permission-denied';
  throw error;
}
function plain(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
function exact(value, keys) {
  if (!plain(value) || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) denial();
  return value;
}
function text(value, min, max) {
  if (typeof value !== 'string' || value.length < min || value.length > max
      || value.trim() !== value || /[\u0000-\u001f\u007f]/.test(value)) denial();
  return value;
}
function httpsUrl(value, max) {
  text(value, 1, max);
  let parsed;
  try { parsed = new URL(value); } catch { denial(); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) denial();
  return parsed.toString();
}
function digest(namespace, ...parts) {
  const hash = crypto.createHash('sha256').update(namespace, 'utf8');
  for (const part of parts) hash.update('\0', 'utf8').update(part, 'utf8');
  return hash.digest('hex');
}
function sha256(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}
function hmac(key, namespace, ...parts) {
  const mac = crypto.createHmac('sha256', key).update(namespace, 'utf8');
  for (const part of parts) mac.update('\0', 'utf8').update(part, 'utf8');
  return mac.digest('hex');
}
function canonicalPayload(request) {
  return JSON.stringify({
    feature: request.feature, intakeId: request.intakeId, to: request.to,
    intakeUrl: request.intakeUrl, employeeName: request.employeeName,
    projectName: request.projectName, messageBody: request.messageBody,
    templateVersion: request.templateVersion, providerAccountSid: request.providerAccountSid,
    callbackBaseUrl: request.callbackBaseUrl
  });
}
function normalize(input) {
  exact(input, REQUEST_KEYS);
  const request = {
    actorUid: text(input.actorUid, 1, 128),
    requestId: text(input.requestId, 32, 32).toLowerCase(),
    feature: text(input.feature, 1, 40), intakeId: text(input.intakeId, 1, 160),
    to: text(input.to, 12, 12), intakeUrl: httpsUrl(input.intakeUrl, 2048),
    employeeName: text(input.employeeName, 0, 160), projectName: text(input.projectName, 1, 160),
    messageBody: text(input.messageBody, 1, 1600), templateVersion: text(input.templateVersion, 1, 64),
    providerAccountSid: text(input.providerAccountSid, 34, 34),
    callbackBaseUrl: httpsUrl(input.callbackBaseUrl, 1024), usageId: text(input.usageId, 11, 11)
  };
  if (!UID.test(request.actorUid) || !HEX32.test(request.requestId)
      || !FEATURES.has(request.feature) || !SAFE_ID.test(request.intakeId)
      || !/^\+1\d{10}$/.test(request.to) || !ACCOUNT_SID.test(request.providerAccountSid)
      || !/^pal-\d{4}-(0[1-9]|1[0-2])$/.test(request.usageId)) denial();
  return Object.freeze(request);
}
function bindings(request, callbackPepper, callbackTokenKeyId) {
  const actorUidHash = digest('PAL_SMS_ACTOR_V1', request.actorUid);
  // Request identity is namespaced to the authenticated UID. Independent users
  // never contend merely because their random request IDs happen to match.
  const requestIdHash = digest('PAL_SMS_REQUEST_V1', request.actorUid, request.requestId);
  const logId = `smsv2_${digest('PAL_SMS_LOG_V2', request.actorUid, request.requestId)}`;
  // This fingerprint covers low-entropy private fields (including phone). Keep
  // it keyed so a stored row cannot be used for offline recipient guessing.
  const payloadHash = hmac(callbackPepper, 'PAL_SMS_PAYLOAD_V2', canonicalPayload(request));
  const callbackToken = hmac(callbackPepper, 'PAL_SMS_CALLBACK_TOKEN_V2', logId, payloadHash);
  return Object.freeze({actorUidHash, requestIdHash, logId, payloadHash, callbackToken,
    callbackTokenKeyId,
    callbackTokenHash: sha256(callbackToken),
    callbackBaseUrlHash: digest('PAL_SMS_CALLBACK_URL_V1', request.callbackBaseUrl),
    // The reservation identity is independent of the caller's current month so
    // an exact retry after month rollover can observe the original usage bucket.
    reservationId: digest('PAL_SMS_RESERVATION_V1', logId),
    sendAttemptId: digest('PAL_SMS_SEND_ATTEMPT_V1', logId, payloadHash)});
}
function expectedClaim(binding, reservedAt) {
  return Object.freeze({schemaVersion: CLAIM_SCHEMA, requestIdHash: binding.requestIdHash,
    actorUidHash: binding.actorUidHash, logId: binding.logId, payloadHash: binding.payloadHash,
    createdAt: reservedAt});
}
function expectedRow(request, binding, reservedAt, usageId = request.usageId) {
  return Object.freeze({schemaVersion: SCHEMA, logId: binding.logId,
    requestIdHash: binding.requestIdHash, actorUidHash: binding.actorUidHash,
    payloadHash: binding.payloadHash, feature: request.feature, intakeId: request.intakeId,
    destinationLast4: request.to.slice(-4),
    templateVersion: request.templateVersion,
    providerAccountSid: request.providerAccountSid,
    callbackBaseUrlHash: binding.callbackBaseUrlHash,
    callbackTokenHash: binding.callbackTokenHash, callbackTokenKeyId: binding.callbackTokenKeyId,
    reservationId: binding.reservationId,
    usageId, reservedUnits: 1, reservationActive: true,
    sendAttemptId: binding.sendAttemptId, providerId: '', pendingProviderCallback: null,
    dispatchState: 'prepared',
    status: 'submitting', reservedAt});
}
function same(actual, expected, keys) {
  exact(actual, keys);
  for (const key of keys) if (actual[key] !== expected[key]) denial();
}
function timestamp(value) {
  if(Number.isSafeInteger(value)&&value>0)return true;
  if(!value||typeof value!=='object'||Array.isArray(value)
    ||!Number.isSafeInteger(value.seconds)||value.seconds<0
    ||!Number.isInteger(value.nanoseconds)||value.nanoseconds<0||value.nanoseconds>999999999)return false;
  const millis=value.seconds*1000+value.nanoseconds/1000000;
  return Number.isFinite(millis)&&millis>0;
}
function validateLifecycle(request, binding, row) {
  if (!plain(row) || !Number.isSafeInteger(row.reservedAt) || row.reservedAt <= 0
      || typeof row.usageId !== 'string' || !/^pal-\d{4}-(0[1-9]|1[0-2])$/.test(row.usageId)) denial();
  const expected = expectedRow(request, binding, row.reservedAt, row.usageId);
  const immutable = ROW_KEYS.filter(key => !['dispatchState', 'errorCode', 'pendingProviderCallback',
    'providerId', 'reservationActive', 'status'].includes(key));
  for (const key of immutable) if (row[key] !== expected[key]) denial();
  const extras = Object.keys(row).filter(key => !ROW_KEYS.includes(key)).sort();
  if (row.dispatchState === 'prepared') {
    same(row, expected, ROW_KEYS); return 'prepared';
  }
  if (row.dispatchState === 'cancelled') {
    if (extras.length || row.reservationActive !== false || row.status !== 'cancelled'
        || row.providerId !== '' || row.pendingProviderCallback !== null) denial();
    return 'cancelled';
  }
  if (row.dispatchState === 'in-flight') {
    if (extras.join('|') !== 'dispatchStartedAt|updatedAt' || !timestamp(row.dispatchStartedAt)
        || !timestamp(row.updatedAt) || row.reservationActive !== true || row.status !== 'submitting'
        || row.providerId !== '' || (row.pendingProviderCallback!==null
          && (exactPendingCallback(row.pendingProviderCallback)===false
            || row.pendingProviderCallback.accountSid!==row.providerAccountSid))) denial();
    return 'in-flight';
  }
  if (row.dispatchState === 'accepted') {
    const allowed = ['dispatchStartedAt', 'errorCode', 'providerAcceptedAt', 'updatedAt'];
    if (Object.hasOwn(row, 'deliveredAt')) allowed.push('deliveredAt');
    if (extras.join('|') !== allowed.sort().join('|') || !timestamp(row.dispatchStartedAt)
        || !timestamp(row.providerAcceptedAt) || !timestamp(row.updatedAt)
        || (Object.hasOwn(row, 'deliveredAt') && !timestamp(row.deliveredAt))
        || row.reservationActive !== true || typeof row.status!=='string'||!DELIVERY_STATUSES.has(row.status)
        || typeof row.providerId!=='string'||!/^SM[0-9a-fA-F]{32}$/.test(row.providerId)
        || row.pendingProviderCallback !== null
        || typeof row.errorCode !== 'string' || (row.errorCode && !/^\d{1,10}$/.test(row.errorCode))) denial();
    if((row.status==='delivered')!==Object.hasOwn(row,'deliveredAt'))denial();
    return 'accepted';
  }
  denial();
}
function ref(db, collection, id) {
  const value = db.collection(collection)?.doc?.(id);
  if (!value || value.path !== `${collection}/${id}`) denial();
  return value;
}
async function read(tx, target) {
  const snapshot = await tx.get(target);
  if (typeof snapshot?.exists !== 'boolean') denial();
  return snapshot.exists ? snapshot.data() : null;
}
function usageCount(row) {
  if (row === null) return 0;
  if (!plain(row) || !Number.isSafeInteger(row.smsSent) || row.smsSent < 0) denial();
  return row.smsSent;
}
function monthlyLimit(settings) {
  if (!plain(settings)) denial();
  const value = Object.hasOwn(settings, 'smsMonthlyLimit') ? settings.smsMonthlyLimit : 1000;
  if (!Number.isSafeInteger(value) || value <= 0 || value > 1000000) denial();
  return value;
}

function createSmsPreparedReservationStore({db, callbackPepper, callbackTokenKeyId,
  nowSeconds, activationMode = 'disabled'} = {}) {
  if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function'
      || !Buffer.isBuffer(callbackPepper) || callbackPepper.length !== 32
      || typeof callbackTokenKeyId !== 'string' || !KEY_ID.test(callbackTokenKeyId)
      || typeof nowSeconds !== 'function' || !['disabled', 'enabled'].includes(activationMode)) {
    throw new TypeError('SMS_PREPARATION_DEPENDENCY_INVALID');
  }
  const privatePepper = Buffer.from(callbackPepper);

  function requestSnapshot(input) {
    try { return normalize(structuredClone(input)); } catch { denial(); }
  }

  async function transactionReserve(request, binding, allowCreate) {
    const logRef = ref(db, 'integrationSmsLogs', binding.logId);
    const claimRef = ref(db, 'integrationSmsRequestClaims', binding.requestIdHash);
    return db.runTransaction(async tx => {
      if (!tx || typeof tx.get !== 'function' || typeof tx.create !== 'function'
          || typeof tx.update !== 'function') denial();
      const [claim, row] = await Promise.all([read(tx, claimRef), read(tx, logRef)]);
      if ((claim === null) !== (row === null)) denial();
      if (row !== null) {
        const replayClaim = expectedClaim(binding, row.reservedAt);
        const lifecycle = validateLifecycle(request, binding, row);
        same(claim, replayClaim, CLAIM_KEYS);
        return Object.freeze({decision: 'OBSERVE_ONLY', logId: binding.logId,
          lifecycle, usageId: row.usageId, sendAttemptId: row.sendAttemptId});
      }
      if (!allowCreate) denial();
      const settingsRef = ref(db, 'integrationSettings', 'pal');
      const usageRef = ref(db, 'usage', request.usageId);
      const [settings, usage] = await Promise.all([read(tx, settingsRef), read(tx, usageRef)]);
      const count = usageCount(usage), limit = monthlyLimit(settings), reservedAt = nowSeconds();
      if (!Number.isSafeInteger(reservedAt) || reservedAt <= 0 || count >= limit) denial();
      const nextRow = expectedRow(request, binding, reservedAt);
      tx.create(claimRef, expectedClaim(binding, reservedAt));
      tx.create(logRef, nextRow);
      if (usage === null) tx.create(usageRef, {smsSent: 1});
      else tx.update(usageRef, {smsSent: count + 1});
      return Object.freeze({decision: 'CREATE_PREPARED', logId: binding.logId,
        usageId: request.usageId, sendAttemptId: binding.sendAttemptId});
    });
  }

  async function reserve(input) {
    const request = requestSnapshot(input);
    const binding = bindings(request, privatePepper, callbackTokenKeyId);
    try { return await transactionReserve(request, binding, activationMode === 'enabled'); }
    catch {
      try { return await transactionReserve(request, binding, false); } catch { denial(); }
    }
  }
  function recoverCallbackToken(input, storedRow) {
    const request = requestSnapshot(input);
    const binding = bindings(request, privatePepper, callbackTokenKeyId);
    const lifecycle = validateLifecycle(request, binding, storedRow);
    if (lifecycle === 'cancelled') denial();
    return binding.callbackToken;
  }
  async function releaseBeforeDispatch(input) {
    const request = requestSnapshot(input);
    const binding = bindings(request, privatePepper, callbackTokenKeyId);
    const logRef = ref(db, 'integrationSmsLogs', binding.logId);
    const claimRef = ref(db, 'integrationSmsRequestClaims', binding.requestIdHash);
    return db.runTransaction(async tx => {
      if (!tx || typeof tx.get !== 'function' || typeof tx.update !== 'function') denial();
      const [claim, row] = await Promise.all([read(tx, claimRef), read(tx, logRef)]);
      if (row === null || claim === null) denial();
      const lifecycle = validateLifecycle(request, binding, row);
      same(claim, expectedClaim(binding, row.reservedAt), CLAIM_KEYS);
      if (lifecycle === 'cancelled') {
        return Object.freeze({decision: 'OBSERVE_RELEASED', logId: binding.logId});
      }
      if (lifecycle !== 'prepared') denial();
      const usageRef = ref(db, 'usage', row.usageId);
      const usage = await read(tx, usageRef), count = usageCount(usage);
      if (count < 1) denial();
      tx.update(logRef, {reservationActive: false, dispatchState: 'cancelled', status: 'cancelled'});
      tx.update(usageRef, {smsSent: count - 1});
      return Object.freeze({decision: 'RELEASED', logId: binding.logId});
    });
  }
  return Object.freeze({reserve, recoverCallbackToken, releaseBeforeDispatch});
}

module.exports = Object.freeze({
  CLAIM_SCHEMA, SCHEMA, createSmsPreparedReservationStore
});
