'use strict';
const {createHash}=require('node:crypto');

const MAX_DAILY_ACCESS_SUBMISSIONS = 150;
const DAILY_ACCESS_FORM_KEYS = new Set(['payroll', 'safety', 'toolbox']);

function boundedText(value, maxLength) {
  if (typeof value !== 'string') return null;
  const normalized = value.replace(/\s+/g, ' ').trim();
  return normalized && normalized.length <= maxLength ? normalized : null;
}

function normalizeDailyAccessSubmission(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const allowedKeys = [
    'confirmedFormKeys', 'employeeName', 'last4Ssn', 'signature', 'timeIn', 'token', 'unionLocal', 'requestSecret'
  ];
  const keys = Object.keys(value);
  if (keys.some(key => !allowedKeys.includes(key)) || allowedKeys.some(key => !keys.includes(key))) return null;

  const token = typeof value.token === 'string' && value.token.length===48 && /^[a-f0-9]{48}$/.test(value.token) ? value.token : null;
  const requestSecret=typeof value.requestSecret==='string'&&value.requestSecret.length===64&&/^[a-f0-9]{64}$/.test(value.requestSecret)?value.requestSecret:null;
  const employeeName = boundedText(value.employeeName, 120);
  const timeIn = typeof value.timeIn === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(value.timeIn)
    ? value.timeIn : null;
  const unionLocal = boundedText(value.unionLocal, 80);
  const last4Ssn = typeof value.last4Ssn === 'string' && value.last4Ssn.length===4 && /^\d{4}$/.test(value.last4Ssn)
    ? value.last4Ssn : null;
  const signature = boundedText(value.signature, 120);
  if (!Array.isArray(value.confirmedFormKeys) || value.confirmedFormKeys.length < 1
      || value.confirmedFormKeys.length > DAILY_ACCESS_FORM_KEYS.size) return null;
  const confirmedFormKeys = value.confirmedFormKeys.slice();
  if (confirmedFormKeys.some(key => typeof key !== 'string' || !DAILY_ACCESS_FORM_KEYS.has(key))
      || new Set(confirmedFormKeys).size !== confirmedFormKeys.length) return null;
  confirmedFormKeys.sort();
  if (!token || !requestSecret || !employeeName || !timeIn || !unionLocal || !last4Ssn || !signature) return null;
  return { token, requestSecret, employeeName, timeIn, unionLocal, last4Ssn, signature, confirmedFormKeys };
}

// Replay possession is independent of an employee name or guessable SSN suffix.
// The 256-bit caller-generated request secret stays in memory, never in records
// or responses. Do not fall back to the old identity-derived document ID.
function dailyAccessReceiptId(token,requestSecret){
  if(typeof token!=='string'||token.length!==48||!/^[a-f0-9]{48}$/.test(token)||typeof requestSecret!=='string'||requestSecret.length!==64||!/^[a-f0-9]{64}$/.test(requestSecret))throw Error('DAILY_ACCESS_REQUEST_INVALID');
  return createHash('sha256').update('pal-daily-access-receipt-v2\0'+token+'\0'+requestSecret).digest('hex');
}

function isExactDailyAccessReplay(existing, expected) {
  if (!existing || typeof existing !== 'object' || !expected) return false;
  return existing.employeeName === expected.employeeName
    && existing.timeIn === expected.timeIn
    && existing.unionLocal === expected.unionLocal
    && existing.last4Ssn === expected.last4Ssn
    && existing.signature === expected.signature
    && Array.isArray(existing.confirmedFormKeys)
    && existing.confirmedFormKeys.length === expected.confirmedFormKeys.length
    && existing.confirmedFormKeys.every((key, index) => key === expected.confirmedFormKeys[index]);
}

async function evaluateDailyAccessTransaction({ transaction, sessionRef, submissionRef, submission, nowMs }) {
  if (!transaction || !sessionRef || !submissionRef || !submission || !Number.isSafeInteger(nowMs)) {
    return { outcome: 'invalid' };
  }
  const sessionSnap = await transaction.get(sessionRef);
  const sessionExists = typeof sessionSnap.exists === 'function' ? sessionSnap.exists() : sessionSnap.exists;
  if (!sessionExists) return { outcome: 'missing' };
  const session = sessionSnap.data() || {};
  if (session.status !== 'Active') return { outcome: 'closed' };
  // A corrupt Timestamp must never turn NaN/Infinity into a live capability.
  // Use the Date intrinsic rather than trusting a returned getTime method;
  // provider/getter failures deny before looking up any submission receipt.
  let expiresMs;
  try {
    const expiry = session.expiresAt;
    if (typeof expiry?.toDate !== 'function') return { outcome: 'expired' };
    expiresMs = Date.prototype.getTime.call(expiry.toDate());
  } catch {
    return { outcome: 'expired' };
  }
  if (!Number.isSafeInteger(expiresMs) || expiresMs <= nowMs) {
    return { outcome: 'expired' };
  }
  const requiredKeys = (Array.isArray(session.forms) ? session.forms : []).map(form => form?.key).sort();
  if (requiredKeys.length !== submission.confirmedFormKeys.length
      || requiredKeys.some((key, index) => key !== submission.confirmedFormKeys[index])) {
    return { outcome: 'confirmations' };
  }
  const existing = await transaction.get(submissionRef);
  const existingExists = typeof existing.exists === 'function' ? existing.exists() : existing.exists;
  if (existingExists) {
    return { outcome: isExactDailyAccessReplay(existing.data(), submission) ? 'replay' : 'conflict', session };
  }
  const capacity = dailyAccessSubmissionDecision({ submissionCount: session.submissionCount });
  return { outcome: capacity, session };
}

function dailyAccessSubmissionDecision({ submissionCount } = {}) {
  const count = submissionCount === undefined ? 0 : submissionCount;
  if (!Number.isSafeInteger(count) || count < 0) return 'invalid';
  return count >= MAX_DAILY_ACCESS_SUBMISSIONS ? 'full' : 'create';
}

module.exports = {
  MAX_DAILY_ACCESS_SUBMISSIONS,
  dailyAccessSubmissionDecision,
  evaluateDailyAccessTransaction,
  isExactDailyAccessReplay,
  normalizeDailyAccessSubmission,
  dailyAccessReceiptId
};
