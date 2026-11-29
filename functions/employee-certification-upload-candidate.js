'use strict';

// INACTIVE. These methods are internal composition ports, not callable handlers.
// Verified actor UIDs are supplied by a future host. Nothing here signs a URL,
// initializes Storage/Auth, exposes an object path to a browser, or deletes data.
const { createEmployeeCertificationOwnerReader } = require('./employee-certification-owner');
const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const generationOK = value => typeof value === 'string' && /^[1-9][0-9]{0,39}(?![\s\S])/.test(value);
const shaOK = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const identityKeys = ['path', 'generation', 'sha256', 'size', 'contentType'];
const bindingKeys = ['authorizationId', 'submissionId', 'ownerUid', 'employeeId', 'linkVersion', 'lockVersion'];
const same = (a, b, keys) => Boolean(a && b && keys.every(key => a[key] === b[key]));
const deny = () => { throw new Error('EMPLOYEE_CERTIFICATION_UPLOAD_DENIED'); };
const timestamp = value => typeof value === 'string'
  && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
  && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

function createEmployeeCertificationUploadCandidate({ db, authApi, now, inspectExactObject, verifyScannerReport }) {
  if (!db || typeof db.runTransaction !== 'function'
      || [now, inspectExactObject, verifyScannerReport].some(p => typeof p !== 'function')) deny();
  const readOwner = createEmployeeCertificationOwnerReader({ db, authApi });
  function ref(collection, id) {
    if (typeof id !== 'string' || !ID.test(id)) deny();
    return db.doc(collection + '/' + id);
  }
  const jobs = id => ref('employeeCertificationScanJobs', id);
  const evidence = id => ref('employeeCertificationScanEvidence', id);
  function time() {
    const value = now();
    if (!timestamp(value)) deny();
    return value;
  }
  async function bound(tx, uid, sid, aid, authState, uploadState) {
    const subRef = ref('employeeCertificationSubmissions', sid);
    const authRef = ref('employeeCertificationUploadAuthorizations', aid);
    const owner = await readOwner(tx, uid);
    const [subDoc, authDoc] = await Promise.all([tx.get(subRef), tx.get(authRef)]);
    if (subDoc.exists !== true || authDoc.exists !== true) deny();
    const sub = subDoc.data(), grant = authDoc.data();
    const binding = { authorizationId: aid, submissionId: sid, ownerUid: uid, employeeId: owner.employeeId,
      linkVersion: owner.facts.link.version, lockVersion: owner.lockVersion };
    const suffix = typeof sub?.fileName === 'string' && sub.fileName.includes('.') && sub.fileName.split('.').pop().toLowerCase();
    const contentType = new Map([['pdf', 'application/pdf'], ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'], ['png', 'image/png']]).get(suffix);
    const path = 'quarantine/employeeCertifications/' + owner.employeeId + '/' + sid + '.' + suffix;
    if (!contentType || !ID.test(owner.employeeId)
        || !same(grant, binding, bindingKeys) || grant.version !== 1 || grant.state !== authState
        || !same(sub, binding, ['submissionId', 'ownerUid', 'employeeId', 'linkVersion'])
        || sub.uploadAuthorizationId !== aid || sub.renewalVersion !== 1 || sub.reviewStatus !== 'pending'
        || sub.uploadState !== uploadState || sub.securityStatus !== 'quarantined' || sub.malwareScanStatus !== 'pending'
        || sub.reservedObjectPath !== path || grant.objectPath !== path || sub.contentType !== contentType
        || grant.contentType !== contentType || sub.size !== grant.size
        || !Number.isSafeInteger(grant.size) || grant.size < 1 || grant.size >= 25 * 1024 * 1024
        || !timestamp(sub.submittedAt) || !timestamp(grant.reservedAt) || !timestamp(grant.expiresAt)
        || sub.submittedAt > grant.reservedAt || Date.parse(grant.expiresAt) - Date.parse(grant.reservedAt) !== 900000) deny();
    return { subRef, authRef, sub, grant, binding };
  }
  function grantWindow(grant, at) {
    if (at < grant.reservedAt || at >= grant.expiresAt) deny();
  }
  function checkObject(object, grant) {
    if (!object || object.path !== grant.objectPath || !generationOK(object.generation) || !shaOK(object.sha256)
        || object.size !== grant.size || object.contentType !== grant.contentType) deny();
  }
  async function safe(work) {
    try { return await work(); } catch { return deny(); }
  }
  return Object.freeze({
    // Internal reservation consumption only. A future signer must enforce a private,
    // create-only grant and expiry, and handle interruption without blind reissue.
    async claimGrant(uid, sid, aid) {
      return safe(() => db.runTransaction(async tx => {
        const { authRef, subRef, sub, grant, binding } = await bound(tx, uid, sid, aid, 'reserved', 'reserved');
        const claimedAt = time();
        grantWindow(grant, claimedAt);
        if (Object.hasOwn(sub, 'objectIdentity') || Object.hasOwn(grant, 'claimedAt')) deny();
        tx.update(authRef, { state: 'claimed', claimedAt });
        tx.update(subRef, { uploadState: 'grant-claimed' });
        return Object.freeze({ ...binding, path: grant.objectPath, contentType: grant.contentType,
          size: grant.size, expiresAt: grant.expiresAt });
      }));
    },

    async verifyClaim(uid, sid, aid, claim) {
      return safe(() => db.runTransaction(async tx => {
        const { grant, binding, sub } = await bound(tx, uid, sid, aid, 'claimed', 'grant-claimed');
        const checked = time();
        grantWindow(grant, checked);
        if (!timestamp(grant.claimedAt) || grant.claimedAt < grant.reservedAt || grant.claimedAt > checked
            || Object.hasOwn(sub, 'objectIdentity') || !same(claim, binding, bindingKeys)
            || claim.path !== grant.objectPath || claim.size !== grant.size
            || claim.contentType !== grant.contentType || claim.expiresAt !== grant.expiresAt) deny();
      }));
    },

    async finalize(uid, sid, aid, generation) {
      if (!generationOK(generation)) deny();
      return safe(async () => {
        const first = await db.runTransaction(async tx => {
          const value = await bound(tx, uid, sid, aid, 'claimed', 'grant-claimed');
          grantWindow(value.grant, time());
          return value;
        });
        // Must read metadata, file signature/prefix and complete SHA-256 from
        // the SAME exact immutable generation of the configured private bucket.
        // Authorization provenance comes from trusted Storage metadata, not HTTP input.
        const observed = await inspectExactObject(Object.freeze({ ...first.binding,
          path: first.grant.objectPath, generation, size: first.grant.size, contentType: first.grant.contentType }));
        if (observed?.authorizationId !== aid || observed?.signatureVerified !== true || observed.generation !== generation
            || !timestamp(observed.createdAt)) deny();
        checkObject(observed, first.grant);
        const objectIdentity = Object.fromEntries(identityKeys.map(key => [key, observed[key]]));
        const createdAt = observed.createdAt;
        return db.runTransaction(async tx => {
          const { subRef, authRef, sub, grant, binding } = await bound(tx, uid, sid, aid, 'claimed', 'grant-claimed');
          const jobRef = jobs(sid);
          if ((await tx.get(jobRef)).exists !== false) deny();
          const finalizedAt = time();
          grantWindow(grant, finalizedAt);
          checkObject(objectIdentity, grant);
          if (!same(binding, first.binding, bindingKeys) || grant.claimedAt !== first.grant.claimedAt
              || grant.expiresAt !== first.grant.expiresAt || !timestamp(grant.claimedAt)
              || grant.claimedAt < grant.reservedAt || createdAt < grant.claimedAt || createdAt > finalizedAt
              || Object.hasOwn(sub, 'objectIdentity')) deny();
          tx.update(authRef, { state: 'consumed', finalizedAt });
          tx.update(subRef, { uploadState: 'finalized', objectIdentity, finalizedAt });
          tx.create(jobRef, { ...binding, version: 1, state: 'queued', objectIdentity, queuedAt: finalizedAt });
          return { submissionId: sid, uploadState: 'finalized', reviewStatus: 'pending' };
        });
      });
    },

    // The injected verifier must authenticate the transport AND bind the
    // verified result body to the configured employee scanner. No raw caller
    // status, claimed token identity, or public-intake callback is trusted.
    async recordScan(request) {
      return safe(async () => {
        const verified = await verifyScannerReport(request);
        if (!verified || !['clean', 'infected', 'error'].includes(verified.result)
            || !timestamp(verified.verifiedUntil)) deny();
        const report = { ...Object.fromEntries(bindingKeys.map(key => [key, verified[key]])),
          result: verified.result, verifiedUntil: verified.verifiedUntil,
          objectIdentity: Object.fromEntries(identityKeys.map(key => [key, verified.objectIdentity?.[key]])) };
        const sid = report.submissionId;
        return db.runTransaction(async tx => {
          const { sub, grant, binding } = await bound(tx, report.ownerUid, sid, report.authorizationId, 'consumed', 'finalized');
          const jobRef = jobs(sid), evidenceRef = evidence(sid);
          const [jobDoc, existing] = await Promise.all([tx.get(jobRef), tx.get(evidenceRef)]);
          if (jobDoc.exists !== true || existing.exists !== false) deny();
          const job = jobDoc.data(), at = time();
          checkObject(sub.objectIdentity, grant);
          if (!same(report, binding, bindingKeys) || !same(job, binding, bindingKeys) || job.version !== 1
              || job.state !== 'queued' || !same(job.objectIdentity, sub.objectIdentity, identityKeys)
              || !same(report.objectIdentity, sub.objectIdentity, identityKeys)
              || !timestamp(sub.finalizedAt) || grant.finalizedAt !== sub.finalizedAt || job.queuedAt !== sub.finalizedAt
              || at < job.queuedAt || at >= report.verifiedUntil) deny();
          tx.create(evidenceRef, { ...binding, trusted: true, result: report.result,
            objectIdentity: report.objectIdentity, recordedAt: at });
          tx.update(jobRef, { state: 'recorded', recordedAt: at });
          return { submissionId: sid, recorded: true };
        });
      });
    }
  });
}
module.exports = { createEmployeeCertificationUploadCandidate };
