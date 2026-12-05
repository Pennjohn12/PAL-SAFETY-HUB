'use strict';

// Employee renewal domain logic. No callable registration, Storage permission,
// scanner invocation or deployment is added by importing this module. Authority
// facts and scan evidence MUST come from trusted server reads, never request data.
const { decideLinkedIdentityAccess } = require('./employee-link-policy');

function fail(message) { throw new Error(message); }
function trustedDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) fail('Trusted ISO time is required.');
  const result = new Date(value);
  if (!Number.isFinite(result.getTime()) || result.toISOString() !== value) fail('Trusted ISO time is required.');
  return result;
}
function dateOnly(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const time = Date.parse(`${value}T00:00:00.000Z`);
  return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value ? value : null;
}
function text(value, max) {
  if (typeof value !== 'string' || !value.trim() || value.length > max) fail('Invalid certification field.');
  return value.trim();
}
function id(value) {
  const result = text(value, 128);
  if (!/^[A-Za-z0-9_-]+$/.test(result)) fail('Invalid certification identifier.');
  return result;
}
function archived(record) {
  return !record || record.archived === true || record.deleted === true
    || String(record.status || '').toLowerCase() === 'archived';
}
function category(record) {
  // Never merge distinct credentials (including OSHA 10/30 or custom titles).
  const type = String(record.type || '').trim().toLowerCase();
  const title = String(record.title || record.name || '').trim().toLowerCase();
  return JSON.stringify([type, title]);
}
function accepted(record) {
  if (archived(record)) return false;
  // Existing Office-created records predate the renewal workflow. Do not
    // reinterpret legacy records as new self-submissions or mutate their history.
  if (record.renewalVersion !== undefined || record.submissionId !== undefined) {
    return record.renewalVersion === 1 && record.reviewStatus === 'approved'
      && record.malwareScanStatus === 'clean' && record.securityStatus === 'clean'
      && Boolean(record.approvedByUid && record.approvedAt && record.objectIdentity);
  }
  if (record.reviewStatus && record.reviewStatus !== 'approved') return false;
  if (record.malwareScanStatus && record.malwareScanStatus !== 'clean') return false;
  if (record.securityStatus && record.securityStatus !== 'clean') return false;
  return true;
}
function selectCurrentCertifications(records, asOf) {
  if (!dateOnly(asOf)) fail('A valid reporting date is required.');
  const eligible = (Array.isArray(records) ? records : []).filter(record => accepted(record)
    && (record.renewalVersion !== 1 || (dateOnly(record.issueDate) && dateOnly(record.expirationDate)
      && record.issueDate <= asOf && record.issueDate <= record.expirationDate)));
  const replacement = new Map();
  for (const record of eligible) {
    // Only explicitly reviewed renewals supersede history; a legacy upload alone
    // does not silently acquire new review semantics. Future/invalid renewals
    // cannot hide existing credentials. Once a renewal expires it remains the
    // current (now expired) representative; superseded history must not reappear.
    if (record.renewalVersion !== 1 || !dateOnly(record.expirationDate)
        || !dateOnly(record.issueDate)
        || record.issueDate > asOf || record.issueDate > record.expirationDate) continue;
    const key = category(record);
    let winner = replacement.get(key) || record;
    for (const candidate of eligible) {
      if (category(candidate) !== key || !dateOnly(candidate.expirationDate)
          || (candidate.renewalVersion === 1 && !dateOnly(candidate.issueDate))
          || (candidate.issueDate && (!dateOnly(candidate.issueDate) || candidate.issueDate > asOf || candidate.issueDate > candidate.expirationDate))) continue;
      if (candidate.expirationDate > winner.expirationDate
          || (candidate.expirationDate === winner.expirationDate && String(candidate.approvedAt || '') > String(winner.approvedAt || ''))) winner = candidate;
    }
    replacement.set(key, winner);
  }
  const emitted = new Set();
  return eligible.filter(record => {
    const key = category(record), winner = replacement.get(key);
    if (!winner) return true;
    if (!dateOnly(record.expirationDate)) return true;
    if (emitted.has(key)) return false;
    if (record !== winner) return false;
    emitted.add(key); return true;
  });
}
function linkedOwner(facts) {
  const result = decideLinkedIdentityAccess(facts);
  if (!result.allowed) fail('Employee ownership could not be verified.');
  return result.linkedIdentity;
}
function prepareSubmission({ facts, submissionId, input, now }) {
  const owner = linkedOwner(facts);
  const issuedAt = trustedDate(now);
  if (!input || Object.keys(input).some(key => !['type', 'title', 'issueDate', 'expirationDate', 'fileName', 'contentType', 'size'].includes(key))) {
    fail('Unsupported certification fields.');
  }
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/New_York', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(issuedAt);
  const day = Object.fromEntries(parts.map(part => [part.type, part.value]));
  const localDay = day.year + '-' + day.month + '-' + day.day;
  const issueDate = dateOnly(input.issueDate), expirationDate = dateOnly(input.expirationDate);
  if (!issueDate || !expirationDate || issueDate > expirationDate || issueDate > localDay) {
    fail('Valid issue and expiration dates are required.');
  }
  const fileName = text(input.fileName, 160);
  if (/[\\/\x00-\x1f]/.test(fileName)) fail('Invalid file name.');
  const types = { pdf: 'application/pdf', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png' };
  if (types[fileName.split('.').pop().toLowerCase()] !== input.contentType
      || !Number.isSafeInteger(input.size) || input.size <= 0 || input.size >= 25 * 1024 * 1024) fail('Unsupported certification file.');
  return Object.freeze({ renewalVersion: 1, submissionId: id(submissionId), employeeId: owner.employeeId,
    ownerUid: owner.authUid, linkVersion: owner.linkVersion, type: text(input.type, 120), title: text(input.title, 160),
    issueDate, expirationDate, fileName, contentType: input.contentType, size: input.size,
    reservedObjectPath: 'quarantine/employeeCertifications/' + id(owner.employeeId) + '/' + id(submissionId) + '.' + fileName.split('.').pop().toLowerCase(),
    submittedAt: issuedAt.toISOString(), reviewStatus: 'pending', securityStatus: 'quarantined', malwareScanStatus: 'pending' });
}
function assertSubmissionOwner(submission, facts) {
  const owner = linkedOwner(facts);
  if (submission?.renewalVersion !== 1 || submission.employeeId !== owner.employeeId
      || submission.ownerUid !== owner.authUid || submission.linkVersion !== owner.linkVersion) fail('Submission ownership changed.');
  return owner;
}
function approveSubmission({ submission, facts, office, scan, now, employeeCertifications }) {
  assertSubmissionOwner(submission, facts);
  // These facts belong to the trusted Office authorization adapter. This pure
  // policy must not be exposed as a callable accepting office/scan from clients.
  if (!office || office.allowed !== true || !office.uid || office.verifiedActive !== true) fail('Active Office authority is required.');
  if (submission.reviewStatus !== 'pending') fail('This submission is not pending review.');
  const identity = submission.objectIdentity;
  const expectedPath = 'quarantine/employeeCertifications/' + id(submission.employeeId) + '/' + id(submission.submissionId) + '.' + submission.fileName.split('.').pop().toLowerCase();
  if (!identity || submission.reservedObjectPath !== expectedPath || identity.path !== expectedPath
      || !/^\d+$/.test(String(identity.generation)) || !/^[a-f0-9]{64}$/.test(identity.sha256 || '')
      || identity.size !== submission.size || identity.contentType !== submission.contentType
      || !scan || scan.trusted !== true || scan.result !== 'clean' || scan.submissionId !== submission.submissionId
      || !scan.objectIdentity || ['path', 'generation', 'sha256', 'size', 'contentType'].some(key => scan.objectIdentity[key] !== identity[key])) {
    fail('Matching trusted clean scan evidence is required.');
  }
  const approvedAt = trustedDate(now);
  if (approvedAt.getTime() < trustedDate(submission.submittedAt).getTime()) fail('Approval cannot precede submission.');
  if (!Array.isArray(employeeCertifications)) fail('The employee certification history is unavailable.');
  if (employeeCertifications.some(cert => cert?.submissionId === submission.submissionId)) fail('Submission already applied.');
  const record = { ...submission, objectIdentity: { ...identity }, reviewStatus: 'approved', securityStatus: 'clean',
    malwareScanStatus: 'clean', approvedAt: approvedAt.toISOString(), approvedByUid: office.uid };
  // Caller must atomically persist both the submission transition and this
  // appended employee history in a transaction, after fresh authority reads.
  return { submission: record, certifications: [...employeeCertifications, record] };
}

module.exports = { dateOnly, accepted, selectCurrentCertifications, prepareSubmission, assertSubmissionOwner, approveSubmission };
