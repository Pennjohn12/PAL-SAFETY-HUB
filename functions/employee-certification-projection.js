'use strict';

const { createEmployeeCertificationOwnerReader } = require('./employee-certification-owner');
const { accepted, dateOnly, selectCurrentCertifications } = require('./employee-certification-renewal');

const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const ACTOR_ID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const SHA256 = /^[a-f0-9]{64}(?![\s\S])/;
const TYPES = new Map([['pdf', 'application/pdf'], ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'], ['png', 'image/png']]);
const OBJECT_KEYS = ['path', 'generation', 'sha256', 'size', 'contentType'];
const COLLECTION = 'employeeCertificationSubmissions';
const deny = () => { throw new Error('EMPLOYEE_CERTIFICATION_PROJECTION_DENIED'); };

function text(value, max) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}
function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString() === value;
}
function display(record, reviewStatus) {
  return Object.freeze({
    type: text(record.type, 120),
    title: text(record.title || record.type || record.name, 160) || 'Certification',
    issueDate: dateOnly(record.issueDate) || '',
    expirationDate: dateOnly(record.expirationDate || record.expires) || '',
    reviewStatus
  });
}
function exactObject(identity, match) {
  return match && OBJECT_KEYS.every(key => identity[key] === match[key]);
}
function submissionPath(row) {
  if (!ID.test(row.employeeId) || typeof row.fileName !== 'string' || !row.fileName.includes('.')
      || /[\\/\x00-\x1f]/.test(row.fileName) || row.fileName.length > 160
      || !Number.isSafeInteger(row.size) || row.size < 1 || row.size >= 25 * 1024 * 1024) deny();
  const extension = row.fileName.split('.').pop().toLowerCase();
  if (!TYPES.has(extension) || TYPES.get(extension) !== row.contentType) deny();
  return 'quarantine/employeeCertifications/' + row.employeeId + '/' + row.submissionId + '.' + extension;
}

// Inactive, read-only server projection. The caller supplies verified request UID
// and the factory supplies a trusted ISO clock. Auth is fresh but is not part of Firestore's
// transaction isolation. No callable or client rule is registered here.
function createEmployeeCertificationProjection({ db, authApi, now }) {
  if (!db || typeof db.runTransaction !== 'function' || typeof now !== 'function') deny();
  const readOwner = createEmployeeCertificationOwnerReader({ db, authApi });

  return async function readCertificationProjection(actorUid) {
    try {
      return await db.runTransaction(async tx => {
        const owner = await readOwner(tx, actorUid);
        // Retired link versions are intentionally not visible after relinking.
        // This is not a complete cross-link history.
        const version = owner.facts.link.version;
        const observedAt = now();
        if (!timestamp(observedAt)) deny();
        const parts = new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', year: 'numeric',
          month: '2-digit', day: '2-digit' }).formatToParts(new Date(observedAt));
        const day = Object.fromEntries(parts.map(part => [part.type, part.value]));
        const asOf = day.year + '-' + day.month + '-' + day.day;
        async function readRows(status, limit) {
          const result = await tx.get(db.collection(COLLECTION)
            .where('employeeId', '==', owner.employeeId).where('ownerUid', '==', actorUid)
            .where('linkVersion', '==', version).where('reviewStatus', '==', status).limit(limit + 1));
          // Refuse a partial history rather than compute a wrong current certificate.
          if (!Array.isArray(result.docs) || result.size !== result.docs.length || result.size > limit) deny();
          const seen = new Set();
          return result.docs.map(doc => {
            const row = doc.data();
            if (typeof doc.id !== 'string' || !ID.test(doc.id) || seen.has(doc.id) || !row
                || row.renewalVersion !== 1 || row.submissionId !== doc.id || row.employeeId !== owner.employeeId
                || row.ownerUid !== actorUid || row.linkVersion !== version || row.reviewStatus !== status
                || !text(row.type, 120) || !text(row.title, 160)
                || !dateOnly(row.issueDate) || !dateOnly(row.expirationDate) || row.issueDate > row.expirationDate
                || !timestamp(row.submittedAt) || row.submittedAt > observedAt || row.reservedObjectPath !== submissionPath(row)) deny();
            seen.add(doc.id);
            return row;
          });
        }
        async function readEvidence(collection, id) {
          const snapshot = await tx.get(db.doc(collection + '/' + id));
          if (snapshot.exists !== true) deny();
          return snapshot.data();
        }
        const pending = await readRows('pending', 12);
        const approved = await readRows('approved', 50);
        for (const row of approved) {
          const identity = row.objectIdentity;
          if (row.uploadState !== 'finalized' || !accepted(row)
              || typeof row.approvedByUid !== 'string' || !ACTOR_ID.test(row.approvedByUid)
              || !timestamp(row.approvedAt) || row.approvedAt < row.submittedAt || row.approvedAt > observedAt
              || !identity || identity.path !== row.reservedObjectPath || typeof identity.generation !== 'string'
              || !/^[1-9][0-9]{0,39}(?![\s\S])/.test(identity.generation)
              || typeof identity.sha256 !== 'string' || !SHA256.test(identity.sha256)
              || identity.size !== row.size || identity.contentType !== row.contentType) deny();
          const [scan, audit] = await Promise.all([
            readEvidence('employeeCertificationScanEvidence', row.submissionId),
            readEvidence('employeeCertificationAudit', row.submissionId)
          ]);
          if (!scan || scan.trusted !== true || scan.result !== 'clean' || scan.submissionId !== row.submissionId
              || !exactObject(identity, scan.objectIdentity)
              || !audit || audit.action !== 'employee-certification-approved' || audit.employeeId !== row.employeeId
              || audit.submissionId !== row.submissionId || audit.actorUid !== row.approvedByUid
              || audit.occurredAt !== row.approvedAt || !exactObject(identity, audit.objectIdentity)) deny();
        }
        const embedded = owner.employee.certifications ?? [];
        if (!Array.isArray(embedded) || embedded.length > 250) deny();
        // Direct Office writes may maintain ordinary legacy records, but no
        // embedded renewal field can confer approval or leak storage metadata.
        const legacy = embedded.filter(row => row && typeof row === 'object' && !Array.isArray(row)
          && !Object.hasOwn(row, 'renewalVersion') && !Object.hasOwn(row, 'submissionId')
          && !Object.hasOwn(row, 'reservedObjectPath') && accepted(row));
        const current = selectCurrentCertifications([...legacy, ...approved], asOf);
        const chosen = new Set(current);
        return Object.freeze({
          currentCertifications: Object.freeze(current.map(row => display(row, 'approved'))),
          pendingCertifications: Object.freeze(pending.map(row => display(row, 'pending'))),
          certificationHistory: Object.freeze([...legacy, ...approved].filter(row => !chosen.has(row))
            .map(row => display(row, 'approved')))
        });
      });
    } catch { deny(); }
  };
}

module.exports = { createEmployeeCertificationProjection };
