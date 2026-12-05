'use strict';

const { createEmployeeCertificationOwnerReader } = require('./employee-certification-owner');
const { prepareSubmission, approveSubmission } = require('./employee-certification-renewal');
const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const RESERVATION_MS = 15 * 60 * 1000;
function deny() { throw new Error('EMPLOYEE_CERTIFICATION_TRANSACTION_DENIED'); }

// Transaction implementation only; not a registered endpoint. Storage grant,
// exact-byte finalization and trusted scanner writers must be integrated before
// this repository is exposed to UI. Client rules remain default-deny for these
// server-owned collections. No arbitrary client scan/Office facts are accepted.
function createEmployeeCertificationRepository({ db, authApi, authorizeOffice, now }) {
  if (!db || typeof db.runTransaction !== 'function' || typeof authorizeOffice !== 'function'
      || typeof now !== 'function') deny();
  const readOwner = createEmployeeCertificationOwnerReader({ db, authApi });
  const submissionRef = value => {
    if (typeof value !== 'string' || !ID.test(value)) deny();
    return db.collection('employeeCertificationSubmissions').doc(value);
  };
  return Object.freeze({
    // Reserve metadata only. The trusted caller supplies a fresh server-generated
    // ID (never from the employee request). No Storage grant or URL is issued here.
    async reserveUpload(actorUid, submissionId, authorizationId) {
      const ref = submissionRef(submissionId);
      if (typeof authorizationId !== 'string' || !ID.test(authorizationId)) deny();
      const authorizationRef = db.collection('employeeCertificationUploadAuthorizations').doc(authorizationId);
      return db.runTransaction(async transaction => {
        const owner = await readOwner(transaction, actorUid);
        const [snapshot, existing] = await Promise.all([transaction.get(ref), transaction.get(authorizationRef)]);
        if (snapshot.exists !== true || existing.exists !== false) deny();
        const record = snapshot.data();
        if (record?.renewalVersion !== 1 || record.submissionId !== submissionId
            || record.ownerUid !== actorUid || record.employeeId !== owner.employeeId
            || record.linkVersion !== owner.facts.link.version || record.reviewStatus !== 'pending'
            || record.uploadState !== 'awaiting-upload' || record.securityStatus !== 'quarantined'
            || record.malwareScanStatus !== 'pending' || Object.hasOwn(record, 'objectIdentity')
            || Object.hasOwn(record, 'uploadAuthorizationId') || Object.hasOwn(record, 'cancelledAt')) deny();
        const reservedAt = now();
        const {type, title, issueDate, expirationDate, fileName, contentType, size} = record;
        const expected = prepareSubmission({facts: owner.facts, submissionId,
          input: {type, title, issueDate, expirationDate, fileName, contentType, size}, now: reservedAt});
        if (record.reservedObjectPath !== expected.reservedObjectPath || typeof record.submittedAt !== 'string' || record.submittedAt > reservedAt) deny();
        const expiresAt = new Date(Date.parse(reservedAt) + RESERVATION_MS).toISOString();
        if (expiresAt.length !== 24 || expiresAt <= reservedAt) deny();
        const authorization = {
          version: 1, authorizationId, submissionId, ownerUid: actorUid, employeeId: owner.employeeId,
          linkVersion: owner.facts.link.version, lockVersion: owner.lockVersion,
          objectPath: expected.reservedObjectPath, contentType, size, reservedAt, expiresAt, state: 'reserved'
        };
        transaction.create(authorizationRef, authorization);
        transaction.update(ref, {uploadState: 'reserved', uploadAuthorizationId: authorizationId});
        return authorization;
      });
    },
    // Explicit owner cancellation releases the pending slot without deleting a
    // submission or file. Only records with no issued upload may use this path;
    // in-flight grant cancellation belongs to the Storage integration.
    async cancelAwaitingUpload(actorUid, submissionId) {
      const ref = submissionRef(submissionId);
      return db.runTransaction(async transaction => {
        const owner = await readOwner(transaction, actorUid);
        const snapshot = await transaction.get(ref);
        if (!snapshot.exists) deny();
        const record = snapshot.data();
        if (record?.submissionId !== submissionId || record.ownerUid !== actorUid
            || record.employeeId !== owner.employeeId || record.linkVersion !== owner.facts.link.version
            || record.reviewStatus !== 'pending' || record.uploadState !== 'awaiting-upload'
            || record.objectIdentity || record.uploadAuthorizationId) deny();
        const cancelledAt = now();
        if (typeof cancelledAt !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(cancelledAt)
            || !Number.isFinite(Date.parse(cancelledAt)) || new Date(cancelledAt).toISOString() !== cancelledAt) deny();
        transaction.update(ref, { reviewStatus: 'cancelled', uploadState: 'cancelled', cancelledAt, cancelledByUid: actorUid });
        return { submissionId, reviewStatus: 'cancelled' };
      });
    },
    // submissionId is generated by the trusted server, never a requested
    // employee target. A collision fails create rather than overwriting history.
    async createPending(actorUid, submissionId, input) {
      const ref = submissionRef(submissionId);
      return db.runTransaction(async transaction => {
        const owner = await readOwner(transaction, actorUid);
        const pending = await transaction.get(db.collection('employeeCertificationSubmissions')
          .where('employeeId', '==', owner.employeeId).where('reviewStatus', '==', 'pending').limit(12));
        if (!Number.isInteger(pending.size) || pending.size < 0 || pending.size >= 12) deny();
        const record = { ...prepareSubmission({ facts: owner.facts, submissionId, input, now: now() }),
          uploadState: 'awaiting-upload' };
        transaction.create(ref, record);
        return { submissionId, reviewStatus: record.reviewStatus, uploadState: record.uploadState };
      });
    },
    async approve(officeRequestAuth, submissionId, expectedOwnerUid) {
      const ref = submissionRef(submissionId);
      return db.runTransaction(async transaction => {
        // The callback is the existing trusted Office authorization integration,
        // must read current profile inside this transaction, and must not use
        // a request-body role or cached client claims as authority.
        const office = await authorizeOffice(transaction, officeRequestAuth);
        const snapshot = await transaction.get(ref);
        if (!snapshot.exists) deny();
        const submission = snapshot.data();
        if (submission?.submissionId !== submissionId || submission.uploadState !== 'finalized'
            || (expectedOwnerUid !== undefined && submission.ownerUid !== expectedOwnerUid)) deny();
        const owner = await readOwner(transaction, submission.ownerUid);
        const scanSnapshot = await transaction.get(db.collection('employeeCertificationScanEvidence').doc(submissionId));
        if (!scanSnapshot.exists) deny();
        // This collection can only be written by the trusted scanner adapter;
        // scanning is not considered integrated merely because this read exists.
        const scan = scanSnapshot.data();
        const aid = submission.uploadAuthorizationId;
        if (typeof aid !== 'string' || !ID.test(aid)) deny();
        const [authorizationSnapshot, jobSnapshot] = await Promise.all([
          transaction.get(db.collection('employeeCertificationUploadAuthorizations').doc(aid)),
          transaction.get(db.collection('employeeCertificationScanJobs').doc(submissionId))
        ]);
        if (authorizationSnapshot.exists !== true || jobSnapshot.exists !== true) deny();
        const authorization = authorizationSnapshot.data(), job = jobSnapshot.data();
        const matches = row => row?.submissionId === submissionId && row.authorizationId === aid
          && row.employeeId === owner.employeeId && row.ownerUid === submission.ownerUid
          && row.linkVersion === owner.facts.link.version && row.lockVersion === owner.lockVersion;
        if (![scan, authorization, job].every(matches) || authorization.version !== 1 || job.version !== 1
            || authorization.state !== 'consumed' || job.state !== 'recorded' || job.recordedAt !== scan.recordedAt
            || submission.finalizedAt !== authorization.finalizedAt || submission.finalizedAt !== job.queuedAt
            || authorization.objectPath !== submission.objectIdentity?.path
            || ['path', 'generation', 'sha256', 'size', 'contentType'].some(key => job.objectIdentity?.[key] !== submission.objectIdentity?.[key])) deny();
        const result = approveSubmission({ submission, facts: owner.facts, office, scan, now: now(),
          employeeCertifications: owner.employee.certifications === undefined ? [] : owner.employee.certifications });
        transaction.update(db.collection('employees').doc(owner.employeeId), { certifications: result.certifications });
        transaction.update(ref, result.submission);
        transaction.create(db.collection('employeeCertificationAudit').doc(submissionId), {
          action: 'employee-certification-approved', employeeId: owner.employeeId, submissionId,
          actorUid: office.uid, occurredAt: result.submission.approvedAt,
          objectIdentity: result.submission.objectIdentity
        });
        return { submissionId, reviewStatus: 'approved' };
      });
    }
  });
}

module.exports = { createEmployeeCertificationRepository };
