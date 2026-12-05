'use strict';

const { createHash } = require('node:crypto');
const linkPolicy = require('./employee-link-policy');

const COLLECTIONS = Object.freeze({
  links: 'employeeIdentityLinks',
  claims: 'employeeIdentityClaims',
  operations: 'employeeIdentityOperations',
  audits: 'employeeIdentityAudit',
  users: 'users',
  employees: 'employees',
  intakes: 'newHireIntakes'
});

function operationId(actorUid, idempotencyKey) {
  return createHash('sha256').update(`${actorUid}:${idempotencyKey}`, 'utf8').digest('hex');
}

function path(collection, id) { return `${collection}/${id}`; }
function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join('|') === [...keys].sort().join('|');
}
function validResult(value) {
  return exactKeys(value, ['code', 'state', 'version']) && value.code === 'COMPLETED'
    && ['pending-office-approval', 'active', 'revoked'].includes(value.state)
    && Number.isInteger(value.version) && value.version > 0;
}
function validId(value) { return typeof value === 'string' && /^[A-Za-z0-9:_-]{1,128}$/.test(value); }
function validOptionalId(value) { return value === null || validId(value); }
function validPositiveInteger(value) { return Number.isInteger(value) && value > 0; }
function validLock(value, operationIdValue, lockVersion) {
  return exactKeys(value, ['operationId', 'lockVersion']) && value.operationId === operationIdValue
    && Number.isInteger(value.lockVersion) && value.lockVersion > 0 && value.lockVersion === lockVersion;
}

function requireUnlockedPair(action, link, claim, targetUid, employeeId) {
  if (action === 'create-pending') {
    if (link != null || claim != null) throw new Error('CREATE_REQUIRES_ABSENT_IDENTITY_PAIR');
    return;
  }
  if (!exactKeys(link, ['authUid','authEmailCanonical','employeeId','intakeId','state','version','authSnapshotHash',
    'employeeSnapshotHash','creatorUid','approvingUid','lockVersion'])
      || !exactKeys(claim, ['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'])
      || !validId(link.authUid) || !validId(link.employeeId) || !validId(link.creatorUid)
      || !validOptionalId(link.approvingUid) || !validPositiveInteger(link.version)
      || !validPositiveInteger(link.lockVersion) || !validPositiveInteger(claim.version)
      || !validPositiveInteger(claim.lockVersion)
      || link.authUid !== targetUid || link.employeeId !== employeeId
      || claim.authUid !== targetUid || claim.employeeId !== employeeId
      || link.authUid !== claim.authUid || link.employeeId !== claim.employeeId
      || link.creatorUid !== claim.creatorUid || link.approvingUid !== claim.approvingUid
      || link.state !== claim.state || link.version !== claim.version || link.lockVersion !== claim.lockVersion) {
    throw new Error('UNLOCKED_IDENTITY_PAIR_MISMATCH');
  }
}

function createEmployeeLinkTransactionAdapter({ store, authApi, snapshotAuth, snapshotEmployee, timestamp }) {
  if (!store || typeof store.transaction !== 'function' || typeof store.read !== 'function'
      || !authApi || typeof authApi.getUser !== 'function'
      || typeof snapshotAuth !== 'function' || typeof snapshotEmployee !== 'function'
      || typeof timestamp !== 'function') throw new Error('Employee link adapter dependencies are required.');

  async function liveEvidence(rawRequest) {
    const targetUid = rawRequest?.target?.authUid;
    const actorUid = rawRequest?.actor?.uid;
    const employeeId = rawRequest?.target?.employeeId;
    const intakeId = rawRequest?.target?.intakeId || '';
    const [actorAuth, targetAuth, employee, intake] = await Promise.all([
      authApi.getUser(actorUid), authApi.getUser(targetUid), store.read(path(COLLECTIONS.employees, employeeId)),
      intakeId ? store.read(path(COLLECTIONS.intakes, intakeId)) : Promise.resolve(null)
    ]);
    if (actorAuth?.uid !== actorUid || targetAuth?.uid !== targetUid) throw new Error('AUTH_LOOKUP_IDENTITY_MISMATCH');
    return { actorAuth, targetAuth, employee, intake,
      authSnapshotHash: snapshotAuth(targetAuth), employeeSnapshotHash: snapshotEmployee(employee) };
  }

  function requestWithEvidence(raw, actorProfile, evidence, current, employeeMatches, intakeMatches) {
    const targetEmail = String(evidence.targetAuth.email || '').trim().toLowerCase();
    const intakeId = raw.target.intakeId || '';
    return {
      ...raw,
      actor: { uid: evidence.actorAuth.uid, emailVerified: evidence.actorAuth.emailVerified === true,
        disabled: evidence.actorAuth.disabled === true, activeProfile: actorProfile?.accountState === 'active'
          && actorProfile?.disabled !== true, officeAuthorized: ['office', 'admin'].includes(String(actorProfile?.role || '').toLowerCase()) },
      target: { ...raw.target, authEmailCanonical: targetEmail,
        authEmailVerified: evidence.targetAuth.emailVerified === true, authDisabled: evidence.targetAuth.disabled === true,
        authSnapshotHash: evidence.authSnapshotHash, employeeSnapshotHash: evidence.employeeSnapshotHash },
      evidence: { authEmailCanonical: targetEmail, authSnapshotHash: evidence.authSnapshotHash,
        employeeExists: Boolean(evidence.employee), employeeId: raw.target.employeeId,
        employeeSnapshotHash: evidence.employeeSnapshotHash, employeeMatchCount: employeeMatches,
        intakeExists: intakeId ? Boolean(evidence.intake) : false, intakeId,
        intakeMatchCount: intakeMatches },
      current
    };
  }

  async function prepare(rawRequest) {
    const evidence = await liveEvidence(rawRequest);
    const opId = operationId(evidence.actorAuth.uid, rawRequest.idempotencyKey);
    const opPath = path(COLLECTIONS.operations, opId);
    return store.transaction(async tx => {
      const linkPath = path(COLLECTIONS.links, rawRequest.target.authUid);
      const claimPath = path(COLLECTIONS.claims, rawRequest.target.employeeId);
      const actorProfilePath = path(COLLECTIONS.users, evidence.actorAuth.uid);
      const targetProfilePath = path(COLLECTIONS.users, rawRequest.target.authUid);
      const liveEmail = String(evidence.targetAuth.email || '').trim().toLowerCase();
      const [existing, actorProfile, targetProfile, link, claim, employee, intake, employeeMatches, intakeMatches] = await Promise.all([
        tx.get(opPath), tx.get(actorProfilePath), tx.get(targetProfilePath), tx.get(linkPath), tx.get(claimPath),
        tx.get(path(COLLECTIONS.employees, rawRequest.target.employeeId)), rawRequest.target.intakeId
          ? tx.get(path(COLLECTIONS.intakes, rawRequest.target.intakeId)) : Promise.resolve(null),
        tx.countMatches(COLLECTIONS.employees, 'emailCanonical', liveEmail, 2), rawRequest.target.intakeId
          ? tx.countMatches(COLLECTIONS.intakes, 'emailCanonical', liveEmail, 2) : Promise.resolve(0)
      ]);
      if (!actorProfile || actorProfile.uid !== evidence.actorAuth.uid
          || String(actorProfile.email || '').trim().toLowerCase() !== String(evidence.actorAuth.email || '').trim().toLowerCase()) {
        throw new Error('ACTOR_PROFILE_IDENTITY_MISMATCH');
      }
      if (!targetProfile || targetProfile.uid !== evidence.targetAuth.uid
          || String(targetProfile.email || '').trim().toLowerCase() !== String(evidence.targetAuth.email || '').trim().toLowerCase()
          || targetProfile.disabled === true || targetProfile.accountState !== 'active') throw new Error('TARGET_PROFILE_DENIED');
      if (!existing) requireUnlockedPair(rawRequest.action, link, claim,
        rawRequest.target.authUid, rawRequest.target.employeeId);
      const current = link ? { state: link.state, version: link.version, authUid: link.authUid,
        authEmailCanonical: link.authEmailCanonical, employeeId: link.employeeId, intakeId: link.intakeId || '',
        authSnapshotHash: link.authSnapshotHash, employeeSnapshotHash: link.employeeSnapshotHash,
        creatorUid: link.creatorUid, approvingUid: link.approvingUid } : null;
      if (!employee || String(employee.emailCanonical || '').trim().toLowerCase() !== liveEmail
          || (rawRequest.target.intakeId && (!intake || String(intake.emailCanonical || '').trim().toLowerCase() !== liveEmail))) {
        throw new Error('SELECTED_EVIDENCE_EMAIL_MISMATCH');
      }
      const request = requestWithEvidence(rawRequest, actorProfile, evidence,
        existing ? existing.normalizedRequest.current : current, employeeMatches, intakeMatches);
      const normalized = linkPolicy.normalizeTransitionRequest(request);
      const fingerprint = linkPolicy.requestFingerprint(normalized);
      if (existing) {
        const retry = linkPolicy.decideIdempotentRequest({ request, stored: { fingerprint: existing.policyFingerprint,
          status: existing.status, lockVersion: existing.lockVersion, resultCode: existing.result?.code || 'PENDING' },
        expectedLockVersion: existing.lockVersion });
        if (!retry.allowed) throw new Error(retry.code);
        if (existing.status === 'pending' && (!exactKeys(link, ['authUid','authEmailCanonical','employeeId','intakeId','state','version',
              'authSnapshotHash','employeeSnapshotHash','creatorUid','approvingUid','operationLock','lockVersion'])
            || !exactKeys(claim, ['employeeId','authUid','creatorUid','approvingUid','state','version','operationLock','lockVersion'])
            || !validLock(link.operationLock, opId, existing.lockVersion)
            || !validLock(claim.operationLock, opId, existing.lockVersion)
            || link?.operationLock?.operationId !== opId
            || claim?.operationLock?.operationId !== opId
            || link.operationLock.lockVersion !== existing.lockVersion
            || claim.operationLock.lockVersion !== existing.lockVersion
            || JSON.stringify(link) !== JSON.stringify(existing.pendingLink)
            || link.authUid !== claim.authUid || link.employeeId !== claim.employeeId
            || link.creatorUid !== claim.creatorUid || link.approvingUid !== claim.approvingUid
            || link.state !== claim.state || link.version !== claim.version)) throw new Error('PENDING_RESUME_STATE_MISMATCH');
        return { operationId: opId, status: existing.status, replay: retry.code, result: existing.result || null };
      }
      if (snapshotEmployee(employee) !== evidence.employeeSnapshotHash
          || (rawRequest.target.intakeId && (!intake || String(intake.id || '') !== rawRequest.target.intakeId))) {
        throw new Error('TRANSACTION_EVIDENCE_CHANGED');
      }
      if (link?.operationLock || (claim && claim.operationLock)) throw new Error('OPERATION_LOCK_CONFLICT');
      const decision = linkPolicy.decideLinkTransition(request);
      if (!decision.allowed) throw new Error(decision.code);
      const lockVersion = (link ? link.lockVersion : 0) + 1;
      const lock = { operationId: opId, lockVersion };
      const pendingState = rawRequest.action === 'revoke' ? 'revoked' : 'pending-office-approval';
      const pendingLink = { authUid: rawRequest.target.authUid, authEmailCanonical: normalized.target.authEmailCanonical,
        employeeId: normalized.target.employeeId, intakeId: normalized.target.intakeId, state: pendingState,
        version: normalized.nextVersion, authSnapshotHash: normalized.target.authSnapshotHash,
        employeeSnapshotHash: normalized.target.employeeSnapshotHash, creatorUid: decision.creatorUid,
        approvingUid: decision.approvingUid, operationLock: lock, lockVersion };
      const operation = { operationId: opId, actorUid: normalized.actor.uid, targetUid: normalized.target.authUid,
        employeeId: normalized.target.employeeId, creatorUid: decision.creatorUid, approvingUid: decision.approvingUid,
        action: normalized.action, status: 'pending', lockVersion,
        policyVersion: linkPolicy.POLICY_VERSION, policyFingerprint: fingerprint, pendingLink,
        normalizedRequest: normalized, reason: normalized.reason, correlationId: normalized.correlationId,
        createdAt: timestamp(), updatedAt: timestamp() };
      tx.set(linkPath, pendingLink);
      tx.set(claimPath, { employeeId: normalized.target.employeeId, authUid: normalized.target.authUid,
        creatorUid: decision.creatorUid, approvingUid: decision.approvingUid,
        state: pendingState, version: normalized.nextVersion, operationLock: lock, lockVersion });
      tx.create(opPath, operation);
      return { operationId: opId, status: 'pending', replay: false };
    });
  }

  async function finish(opId) {
    const existing = await store.read(path(COLLECTIONS.operations, opId));
    if (!existing) throw new Error('OPERATION_NOT_FOUND');
    if (!validId(existing.actorUid) || !validId(existing.targetUid) || !validId(existing.employeeId)
        || !existing.pendingLink || !validId(existing.pendingLink.employeeId)
        || typeof existing.pendingLink.intakeId !== 'string' || existing.pendingLink.intakeId.length > 128) {
      throw new Error('OPERATION_PREREAD_SCHEMA_MISMATCH');
    }
    const [actorAuth, targetAuth] = await Promise.all([authApi.getUser(existing.actorUid), authApi.getUser(existing.targetUid)]);
    if (actorAuth?.uid !== existing.actorUid || targetAuth?.uid !== existing.targetUid) {
      throw new Error('AUTH_LOOKUP_IDENTITY_MISMATCH');
    }
    return store.transaction(async tx => {
      const opPath = path(COLLECTIONS.operations, opId);
      const linkPath = path(COLLECTIONS.links, existing.targetUid);
      const claimPath = path(COLLECTIONS.claims, existing.employeeId);
      const auditPath = path(COLLECTIONS.audits, opId);
      const liveEmail = String(targetAuth.email || '').trim().toLowerCase();
      const [operation, link, claim, actorProfile, targetProfile, employee, intake, employeeMatches, intakeMatches, existingAudit] = await Promise.all([
        tx.get(opPath), tx.get(linkPath), tx.get(claimPath), tx.get(path(COLLECTIONS.users, existing.actorUid)),
        tx.get(path(COLLECTIONS.users, existing.targetUid)), tx.get(path(COLLECTIONS.employees, existing.employeeId)),
        existing.pendingLink.intakeId ? tx.get(path(COLLECTIONS.intakes, existing.pendingLink.intakeId)) : Promise.resolve(null),
        tx.countMatches(COLLECTIONS.employees, 'emailCanonical', liveEmail, 2), existing.pendingLink.intakeId
          ? tx.countMatches(COLLECTIONS.intakes, 'emailCanonical', liveEmail, 2) : Promise.resolve(0),
        tx.get(auditPath)
      ]);
      if (!operation || operation.operationId !== opId || operation.actorUid !== existing.actorUid
          || operation.targetUid !== existing.targetUid || operation.employeeId !== existing.employeeId
          || operation.actorUid !== operation.normalizedRequest?.actor?.uid
          || operation.targetUid !== operation.normalizedRequest?.target?.authUid
          || operation.employeeId !== operation.normalizedRequest?.target?.employeeId
          || operation.action !== operation.normalizedRequest?.action
          || operation.pendingLink?.version !== operation.normalizedRequest?.nextVersion
          || operation.policyVersion !== linkPolicy.POLICY_VERSION
          || !/^[a-f0-9]{64}$/.test(operation.policyFingerprint)) throw new Error('OPERATION_SCHEMA_MISMATCH');
      let canonicalRequest;
      try { canonicalRequest = linkPolicy.normalizeTransitionRequest(operation.normalizedRequest); }
      catch { throw new Error('NORMALIZED_REQUEST_SCHEMA_MISMATCH'); }
      if (JSON.stringify(canonicalRequest) !== JSON.stringify(operation.normalizedRequest)
          || operation.policyFingerprint !== linkPolicy.requestFingerprint(canonicalRequest)) {
        throw new Error('NORMALIZED_REQUEST_SCHEMA_MISMATCH');
      }
      const transitionDecision = linkPolicy.decideLinkTransition(canonicalRequest);
      if (!transitionDecision.allowed || operation.creatorUid !== transitionDecision.creatorUid
          || operation.approvingUid !== transitionDecision.approvingUid) {
        throw new Error('OPERATION_PROVENANCE_MISMATCH');
      }
      if (!Number.isInteger(operation.lockVersion) || operation.lockVersion < 1
          || operation.actorUid !== canonicalRequest.actor.uid
          || operation.targetUid !== canonicalRequest.target.authUid
          || operation.employeeId !== canonicalRequest.target.employeeId
          || operation.action !== canonicalRequest.action || operation.reason !== canonicalRequest.reason
          || operation.correlationId !== canonicalRequest.correlationId) throw new Error('OPERATION_REQUEST_BINDING_MISMATCH');
      const pendingState = canonicalRequest.action === 'revoke' ? 'revoked' : 'pending-office-approval';
      const expectedLock = { operationId: opId, lockVersion: operation.lockVersion };
      const expectedPendingLink = { authUid: canonicalRequest.target.authUid,
        authEmailCanonical: canonicalRequest.target.authEmailCanonical, employeeId: canonicalRequest.target.employeeId,
        intakeId: canonicalRequest.target.intakeId, state: pendingState, version: canonicalRequest.nextVersion,
        authSnapshotHash: canonicalRequest.target.authSnapshotHash,
        employeeSnapshotHash: canonicalRequest.target.employeeSnapshotHash,
        creatorUid: operation.creatorUid, approvingUid: operation.approvingUid,
        operationLock: expectedLock, lockVersion: operation.lockVersion };
      const expectedClaim = { employeeId: canonicalRequest.target.employeeId, authUid: canonicalRequest.target.authUid,
        creatorUid: operation.creatorUid, approvingUid: operation.approvingUid,
        state: pendingState, version: canonicalRequest.nextVersion, operationLock: expectedLock,
        lockVersion: operation.lockVersion };
      if (JSON.stringify(operation.pendingLink) !== JSON.stringify(expectedPendingLink)) {
        throw new Error('OPERATION_PENDING_BINDING_MISMATCH');
      }
      const operationKeys = ['operationId','actorUid','targetUid','employeeId','creatorUid','approvingUid','action','status','lockVersion',
        'policyVersion','policyFingerprint','pendingLink','normalizedRequest','reason','correlationId','createdAt','updatedAt'];
      if (operation.status === 'completed') {
        const expectedState = operation.action === 'revoke' ? 'revoked'
          : operation.action === 'create-pending' ? 'pending-office-approval' : 'active';
        const expectedAudit = linkPolicy.shapeAudit({ action: operation.action, result: 'COMPLETED',
          actorUid: operation.actorUid, targetAuthUid: operation.targetUid, employeeId: operation.employeeId,
          oldState: operation.action === 'create-pending' ? 'none' : operation.action === 'approve'
            ? 'pending-office-approval' : operation.action === 'revoke' ? 'active' : 'revoked',
          newState: expectedState, oldVersion: operation.pendingLink.version - 1,
          newVersion: operation.pendingLink.version, correlationId: operation.correlationId });
        if (!exactKeys(operation, [...operationKeys, 'result']) || !validResult(operation.result) || !existingAudit || existingAudit.operationId !== opId
            || existingAudit.policyFingerprint !== operation.policyFingerprint || existingAudit.result !== 'COMPLETED'
            || existingAudit.action !== operation.action || existingAudit.correlationId !== operation.correlationId
            || operation.result.state !== expectedState || operation.result.version !== operation.pendingLink.version
            || !exactKeys(existingAudit, ['policyVersion','action','result','actor','target','employee','oldState','newState',
              'oldVersion','newVersion','correlationId','operationId','policyFingerprint','occurredAt'])
            || Object.entries(expectedAudit).some(([key, value]) => existingAudit[key] !== value)
            || existingAudit.occurredAt == null) {
          throw new Error('COMPLETED_REPLAY_EVIDENCE_MISMATCH');
        }
        return operation.result;
      }
      if (!exactKeys(operation, operationKeys) || operation.status !== 'pending' || operation.result !== undefined
          || !['create-pending', 'approve', 'revoke', 'relink'].includes(operation.action)
          || !exactKeys(operation.pendingLink, ['authUid','authEmailCanonical','employeeId','intakeId','state','version',
            'authSnapshotHash','employeeSnapshotHash','creatorUid','approvingUid','operationLock','lockVersion'])
          || !validLock(operation.pendingLink.operationLock, opId, operation.lockVersion)
          || !exactKeys(claim, ['employeeId','authUid','creatorUid','approvingUid','state','version','operationLock','lockVersion'])
          || !validLock(claim.operationLock, opId, operation.lockVersion)
          || JSON.stringify(link) !== JSON.stringify(expectedPendingLink)
          || JSON.stringify(claim) !== JSON.stringify(expectedClaim)
          || JSON.stringify(link) !== JSON.stringify(operation.pendingLink)
          || claim?.authUid !== operation.targetUid || claim?.employeeId !== operation.employeeId
          || claim?.creatorUid !== operation.creatorUid || claim?.approvingUid !== operation.approvingUid
          || claim?.state !== operation.pendingLink.state || claim?.version !== operation.pendingLink.version
          || claim?.operationLock?.operationId !== opId || claim?.operationLock?.lockVersion !== operation.lockVersion) {
        throw new Error('PENDING_PACKAGE_MISMATCH');
      }
      if (!operation || operation.policyFingerprint !== existing.policyFingerprint
          || link?.operationLock?.operationId !== opId || claim?.operationLock?.operationId !== opId
          || link.operationLock.lockVersion !== operation.lockVersion || claim.operationLock.lockVersion !== operation.lockVersion) {
        throw new Error('STALE_OPERATION_STATE');
      }
      if (actorAuth.disabled || !actorAuth.emailVerified || actorProfile?.disabled === true
          || actorProfile?.accountState !== 'active' || !['office', 'admin'].includes(String(actorProfile?.role || '').toLowerCase())) {
        throw new Error('ACTOR_AUTHORITY_LOST');
      }
      if (actorProfile?.uid !== actorAuth.uid
          || String(actorProfile?.email || '').trim().toLowerCase() !== String(actorAuth.email || '').trim().toLowerCase()) {
        throw new Error('ACTOR_PROFILE_IDENTITY_MISMATCH');
      }
      const targetEmail = liveEmail;
      if (targetAuth.disabled || !targetAuth.emailVerified || targetProfile?.disabled === true
          || targetProfile?.accountState !== 'active' || targetProfile?.uid !== targetAuth.uid
          || String(targetProfile?.email || '').trim().toLowerCase() !== targetEmail
          || targetEmail !== link.authEmailCanonical || snapshotAuth(targetAuth) !== link.authSnapshotHash
          || snapshotEmployee(employee) !== link.employeeSnapshotHash
          || employeeMatches !== 1 || String(employee?.emailCanonical || '').trim().toLowerCase() !== targetEmail
          || (link.intakeId && (!intake || String(intake.id || '') !== link.intakeId || intakeMatches !== 1
            || String(intake.emailCanonical || '').trim().toLowerCase() !== targetEmail))) throw new Error('FINAL_EVIDENCE_MISMATCH');
      const finalState = operation.action === 'revoke' ? 'revoked'
        : operation.action === 'create-pending' ? 'pending-office-approval' : 'active';
      const finalLink = { ...link, state: finalState };
      delete finalLink.operationLock;
      const finalClaim = { ...claim, state: finalState };
      delete finalClaim.operationLock;
      const audit = linkPolicy.shapeAudit({ action: operation.action, result: 'COMPLETED', actorUid: operation.actorUid,
        targetAuthUid: operation.targetUid, employeeId: operation.employeeId,
        oldState: operation.action === 'create-pending' ? 'none' : operation.action === 'approve' ? 'pending-office-approval'
          : operation.action === 'revoke' ? 'active' : 'revoked', newState: finalState,
        oldVersion: finalLink.version - 1, newVersion: finalLink.version, correlationId: operation.correlationId });
      const result = { code: 'COMPLETED', state: finalState, version: finalLink.version };
      tx.set(linkPath, finalLink); tx.set(claimPath, finalClaim);
      tx.create(auditPath, { ...audit, operationId: opId, policyFingerprint: operation.policyFingerprint,
        occurredAt: timestamp() });
      tx.set(opPath, { ...operation, status: 'completed', result, updatedAt: timestamp() });
      return result;
    });
  }

  return Object.freeze({ prepare, finish, collections: COLLECTIONS });
}

module.exports = { COLLECTIONS, createEmployeeLinkTransactionAdapter, operationId };
