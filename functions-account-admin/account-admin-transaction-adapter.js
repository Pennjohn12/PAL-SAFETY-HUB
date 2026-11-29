'use strict';

const crypto = require('crypto');
const accountAdmin = require('./account-admin-workflow');
const accountPolicy = require('./account-access-policy');
const { authorizePrivilegedRoleLifecycle } = require('./privileged-role-lifecycle-policy');

function currentEnrollments(authUser) {
  const factors = authUser?.multiFactor?.enrolledFactors;
  if (!Array.isArray(factors)) return [];
  return factors.map(factor => ({ uid: factor?.uid, factorId: factor?.factorId }));
}

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join('|') === [...keys].sort().join('|');
}

function requirePrivilegedTargetEnrollment(authUser, action, newRole) {
  if (!['assign-role', 'reenable'].includes(action) || !['admin', 'office'].includes(newRole)) return;
  const factors = currentEnrollments(authUser);
  const seen = new Set();
  if (authUser?.disabled === true || authUser?.emailVerified !== true || factors.length < 1 || factors.length > 20) {
    throw new Error('Privileged target MFA is required.');
  }
  for (const factor of factors) {
    if (!exactKeys(factor, ['uid', 'factorId']) || typeof factor.uid !== 'string'
        || !/^[A-Za-z0-9:_-]{1,128}$/.test(factor.uid) || !['phone', 'totp'].includes(factor.factorId)
        || seen.has(factor.uid)) throw new Error('Privileged target MFA is required.');
    seen.add(factor.uid);
  }
}

function requireExactCompletedReplay({ operation, audit, targetProfile, request, requestFingerprint, operationId }) {
  const operationKeys = ['actorUid','targetUid','action','reason','idempotencyKey','requestFingerprint','policyVersion',
    'operationVersion','status','oldRole','newRole','oldState','pendingSnapshot','revokeRequired','executionPlan',
    'createdAt','updatedAt','finalState','result'];
  const resultKeys = ['status','action','targetUid','finalState'];
  const auditKeys = ['actorUid','targetUid','action','oldRole','newRole','oldState','newState','reason',
    'correlationId','targetEmailMasked','occurredAt'];
  const snapshotKeys = ['uid','email','role','accessLevel','admin','isAdmin','disabled','accountState'];
  const finalState = operation?.action === 'disable' ? 'disabled' : 'active';
  const pendingState = operation?.action === 'assign-role' ? 'role-change-pending'
    : operation?.action === 'disable' ? 'disable-pending' : 'reenable-pending';
  const expectedPlan = operation?.action === 'assign-role' ? ['deny-profile','revoke-tokens','finish-active']
    : operation?.action === 'disable' ? ['deny-profile','disable-auth','revoke-tokens','finish-disabled']
      : ['keep-profile-denied','enable-auth','revoke-tokens','finish-active'];
  if (!exactKeys(operation, operationKeys) || !exactKeys(operation.pendingSnapshot, snapshotKeys)
      || !exactKeys(operation.result, resultKeys) || !exactKeys(audit, auditKeys)
      || operation.actorUid !== request.actorUid || operation.targetUid !== request.targetUid
      || operation.action !== request.action || operation.reason !== request.reason
      || operation.idempotencyKey !== request.idempotencyKey || operation.requestFingerprint !== requestFingerprint
      || !/^[a-f0-9]{64}$/.test(operation.requestFingerprint)
      || operation.policyVersion !== accountAdmin.POLICY_VERSION
      || !Number.isSafeInteger(operation.operationVersion) || operation.operationVersion < 1
      || operation.status !== 'complete' || operation.revokeRequired !== true
      || !Array.isArray(operation.executionPlan)
      || JSON.stringify(operation.executionPlan) !== JSON.stringify(expectedPlan)
      || !accountPolicy.ASSIGNABLE_ROLES.includes(operation.oldRole)
      || !accountPolicy.ASSIGNABLE_ROLES.includes(operation.newRole)
      || !accountAdmin.ACCOUNT_STATES.includes(operation.oldState)
      || operation.pendingSnapshot.uid !== operation.targetUid
      || operation.pendingSnapshot.email !== String(targetProfile.email || '').trim().toLowerCase()
      || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(operation.pendingSnapshot.email)
      || !accountPolicy.ASSIGNABLE_ROLES.includes(operation.pendingSnapshot.role)
      || !accountPolicy.ASSIGNABLE_ROLES.includes(operation.pendingSnapshot.accessLevel)
      || typeof operation.pendingSnapshot.admin !== 'boolean'
      || typeof operation.pendingSnapshot.isAdmin !== 'boolean'
      || operation.pendingSnapshot.disabled !== true || operation.pendingSnapshot.accountState !== pendingState
      || operation.createdAt == null || operation.updatedAt == null
      || operation.finalState !== finalState || operation.result.status !== 'complete'
      || operation.result.action !== operation.action || operation.result.targetUid !== operation.targetUid
      || operation.result.finalState !== finalState) throw new Error('Completed account operation is invalid.');
  const expectedAudit = accountAdmin.auditRecord({ actor: { uid: operation.actorUid }, targetProfile,
    request: { action: operation.action, targetUid: operation.targetUid, reason: operation.reason,
      idempotencyKey: operation.idempotencyKey, nextRole: operation.newRole }, oldRole: operation.oldRole,
    newRole: operation.newRole, oldState: operation.oldState, newState: finalState, correlationId: operationId });
  if (audit.occurredAt == null || Object.entries(expectedAudit).some(([key, value]) => audit[key] !== value)) {
    throw new Error('Completed account audit is invalid.');
  }
  return Object.freeze({ status: 'complete', action: operation.action,
    targetUid: operation.targetUid, finalState });
}

function actorLifecycleEvidence(actorProfile, actorAuth, privilegedEvidence, cleanEmail) {
  const validAfter = Date.parse(actorAuth?.tokensValidAfterTime);
  const revoked = !Number.isFinite(validAfter)
    || privilegedEvidence?.authTime < Math.floor(validAfter / 1000);
  if (cleanEmail(actorAuth?.email) !== privilegedEvidence?.email
      || cleanEmail(actorProfile?.email) !== privilegedEvidence?.email) throw new Error('Actor identity mismatch.');
  return { uid: actorProfile.uid, role: actorProfile.role, accessLevel: actorProfile.accessLevel,
    accountState: actorProfile.accountState, profileDisabled: accountPolicy.isDisabledProfile(actorProfile),
    authUid: actorAuth?.uid, authDisabled: actorAuth?.disabled === true,
    emailVerified: actorAuth?.emailVerified === true, authAgeSeconds: privilegedEvidence?.ageSeconds,
    sessionRevoked: revoked, sessionFactor: { uid: privilegedEvidence?.factorUid,
      factorId: privilegedEvidence?.factorType }, currentEnrollments: currentEnrollments(actorAuth) };
}

function targetLifecycleEvidence(targetProfile, targetAuth) {
  return { uid: targetProfile.uid, authUid: targetAuth?.uid,
    currentRole: accountPolicy.cleanRole(targetProfile.role || targetProfile.accessLevel || 'employee'),
    accountState: accountAdmin.currentAccountState(targetProfile),
    profileDisabled: accountPolicy.isDisabledProfile(targetProfile), authDisabled: targetAuth?.disabled === true,
    emailVerified: targetAuth?.emailVerified === true, currentEnrollments: currentEnrollments(targetAuth),
    operationLock: targetProfile.accountAdminLock ?? null };
}

function lifecycleOperation(operation, operationId) {
  return { operationId, actorUid: operation.actorUid, targetUid: operation.targetUid, action: operation.action,
    nextRole: operation.action === 'disable' ? '' : operation.newRole,
    status: operation.status, operationVersion: operation.operationVersion,
    revokeRequired: operation.revokeRequired };
}

function createAccountAdminTransactionAdapter({ db, authApi, fieldValue, bootstrapEmails, cleanEmail }) {
  if (!db || !authApi || !fieldValue || !bootstrapEmails || typeof cleanEmail !== 'function') {
    throw new Error('Account transaction adapter dependencies are required.');
  }

  async function begin(auth, rawData, expectedAction, actor, privilegedEvidence, reportSubstage = () => {}) {
    const request = accountAdmin.normalizeRequest({ ...rawData, action: expectedAction });
    const requestFingerprint = accountAdmin.requestFingerprint(actor.uid, request);
    const operationId = crypto.createHash('sha256').update(`${actor.uid}:${request.idempotencyKey}`).digest('hex');
    const operationRef = db.collection('accountAdminOperations').doc(operationId);
    const targetRef = db.collection('users').doc(request.targetUid);
    const actorRef = db.collection('users').doc(actor.uid);
    const auditRef = db.collection('accountAdminAudit').doc(operationId);
    reportSubstage('prepare-existing-operation');
    const preexistingSnap = await operationRef.get();
    if (preexistingSnap.exists) {
      reportSubstage('prepare-policy');
      const preexisting = preexistingSnap.data() || {};
      if (preexisting.requestFingerprint !== requestFingerprint || preexisting.policyVersion !== accountAdmin.POLICY_VERSION) {
        throw new Error('Idempotency request mismatch.');
      }
    }
    reportSubstage('prepare-target-auth');
    const [targetAuth, actorAuth] = await Promise.all([authApi.getUser(request.targetUid), authApi.getUser(actor.uid)]);
    const actorTokenEmail = cleanEmail(auth.token?.email);
    const prepared = await db.runTransaction(async transaction => {
      reportSubstage('prepare-transaction-read');
      const [operationSnap, targetSnap, actorSnap, usersSnap, auditSnap] = await Promise.all([
        transaction.get(operationRef), transaction.get(targetRef), transaction.get(actorRef),
        transaction.get(db.collection('users').limit(500)), transaction.get(auditRef)
      ]);
      reportSubstage('prepare-policy');
      if (!targetSnap.exists) throw new Error('Target account profile was not found.');
      if (!actorSnap.exists) throw new Error('Verified active Admin required.');
      if (usersSnap.size >= 500) throw new Error('Active Admin inventory exceeds the reviewed bound.');
      const freshActorProfile = actorSnap.data() || {};
      if (!actorTokenEmail || cleanEmail(freshActorProfile.email) !== actorTokenEmail
        || String(freshActorProfile.uid || '') !== actor.uid) throw new Error('Actor identity mismatch.');
      const freshActor = accountAdmin.requireActor({
        auth: { uid: actor.uid, token: { email_verified: auth.token?.email_verified, email: actorTokenEmail } },
        profile: freshActorProfile,
        effectiveAdmin: accountPolicy.isActiveAdmin(freshActorProfile) || bootstrapEmails.has(actorTokenEmail)
      });
      const targetProfile = targetSnap.data() || {};
      accountAdmin.requireExactIdentity(targetProfile, targetAuth, request.targetUid);
      const lifecycleActor = actorLifecycleEvidence(freshActorProfile, actorAuth, privilegedEvidence, cleanEmail);
      const lifecycleTarget = targetLifecycleEvidence(targetProfile, targetAuth);
      const activeAdminProfiles = usersSnap.docs.map(item => item.data() || {})
        .filter(profile => accountAdmin.currentAccountState(profile) === 'active' && accountPolicy.isActiveAdmin(profile));
      const otherActiveAdminCount = activeAdminProfiles.filter(profile => String(profile.uid || '') !== request.targetUid).length;
      if (operationSnap.exists) {
        const existing = operationSnap.data() || {};
        const status = accountAdmin.requirePendingOperation({ operation: existing, requestFingerprint, profile: targetProfile,
          authUser: targetAuth, targetUid: request.targetUid, operationId });
        if (status === 'pending' && auditSnap.exists) throw new Error('Pending account audit conflict.');
        const completedResult = status === 'complete' ? requireExactCompletedReplay({ operation: existing,
          audit: auditSnap.exists ? auditSnap.data() || {} : null, targetProfile,
          request: { actorUid: actor.uid, ...request }, requestFingerprint, operationId }) : null;
        const lifecycle = authorizePrivilegedRoleLifecycle({ mode: 'recovery', action: existing.action,
          actor: lifecycleActor, target: lifecycleTarget, nextRole: existing.action === 'disable' ? '' : existing.newRole,
          otherActiveAdminCount, operation: lifecycleOperation(existing, operationId) });
        if (status === 'complete') return { ...existing, operationId, duplicate: true,
          executionPlan: lifecycle.steps, result: completedResult };
        return { ...existing, operationId, resumed: true, executionPlan: lifecycle.steps };
      }
      if (auditSnap.exists) throw new Error('Account audit conflict.');
      if (targetProfile.accountAdminLock?.operationId) throw new Error('Another account operation is already active.');
      const activeAdminCount = activeAdminProfiles.length;
      const decision = accountAdmin.authorizeChange({ actor: freshActor, targetProfile, targetAuth, request,
        activeAdminCount, targetEffectiveAdmin: accountPolicy.isActiveAdmin(targetProfile) });
      const oldRole = decision.currentRole || 'employee';
      const newRole = request.action === 'reenable' ? request.nextRole
        : request.action === 'assign-role' ? request.nextRole : oldRole;
      const lifecycle = authorizePrivilegedRoleLifecycle({ mode: 'new', action: request.action,
        actor: lifecycleActor, target: lifecycleTarget, nextRole: request.action === 'disable' ? '' : newRole,
        otherActiveAdminCount, operation: null });
      const operationVersion = Number(targetProfile.accountAdminVersion || 0) + 1;
      const lock = { operationId, version: operationVersion };
      const pendingUpdate = accountAdmin.pendingProfileUpdate(request.action, lock, oldRole);
      const pendingSnapshot = accountAdmin.profileSecuritySnapshot({ ...targetProfile, ...pendingUpdate });
      const operation = { actorUid: actor.uid, targetUid: request.targetUid, action: request.action,
        reason: request.reason, idempotencyKey: request.idempotencyKey, requestFingerprint,
        policyVersion: accountAdmin.POLICY_VERSION, operationVersion, status: 'pending', oldRole, newRole,
        oldState: decision.state, pendingSnapshot, revokeRequired: true, executionPlan: lifecycle.steps,
        createdAt: fieldValue.serverTimestamp(), updatedAt: fieldValue.serverTimestamp() };
      reportSubstage('prepare-commit');
      transaction.update(targetRef, { ...pendingUpdate, accountAdminVersion: operationVersion,
        accessUpdatedAt: fieldValue.serverTimestamp(), accessUpdatedBy: actor.uid });
      transaction.create(operationRef, operation);
      return { ...operation, operationId, resumed: false };
    });
    return { actor, request, requestFingerprint, targetAuth, prepared, operationRef, targetRef, auditRef };
  }

  async function finish(context, newState) {
    const { actor, request, requestFingerprint, prepared, operationRef, targetRef, auditRef } = context;
    const finalAuth = await authApi.getUser(request.targetUid);
    await db.runTransaction(async transaction => {
      const [operationSnap, targetSnap, auditSnap] = await Promise.all([
        transaction.get(operationRef), transaction.get(targetRef), transaction.get(auditRef)
      ]);
      const operation = operationSnap.data() || {};
      if (operation.status === 'complete') return;
      if (!targetSnap.exists || operation.requestFingerprint !== requestFingerprint
        || operation.actorUid !== actor.uid || operation.targetUid !== request.targetUid) throw new Error('Operation state mismatch.');
      const target = targetSnap.data() || {};
      accountAdmin.requireFinishState({ operation, requestFingerprint, profile: target, authUser: finalAuth,
        targetUid: request.targetUid, operationId: prepared.operationId });
      if (request.action === 'disable' && finalAuth.disabled !== true) throw new Error('Auth disable did not complete.');
      if (request.action !== 'disable' && (finalAuth.disabled === true || finalAuth.emailVerified !== true)) {
        throw new Error('Target Auth account is not verified and active.');
      }
      requirePrivilegedTargetEnrollment(finalAuth, request.action, prepared.newRole);
      transaction.update(targetRef, { ...accountAdmin.finalProfileUpdate(request.action, prepared.newRole),
        accountAdminLock: fieldValue.delete(), accessUpdatedAt: fieldValue.serverTimestamp(), accessUpdatedBy: actor.uid });
      if (!auditSnap.exists) {
        const storedRequest = { action: operation.action, targetUid: operation.targetUid, reason: operation.reason,
          idempotencyKey: operation.idempotencyKey, nextRole: operation.newRole };
        transaction.create(auditRef, { ...accountAdmin.auditRecord({ actor, targetProfile: target, request: storedRequest,
          oldRole: prepared.oldRole, newRole: prepared.newRole, oldState: prepared.oldState, newState,
          correlationId: prepared.operationId }), occurredAt: fieldValue.serverTimestamp() });
      }
      const result = { status: 'complete', action: operation.action, targetUid: operation.targetUid, finalState: newState };
      transaction.update(operationRef, { status: 'complete', finalState: newState, result,
        updatedAt: fieldValue.serverTimestamp() });
    });
    return { status: 'complete', action: request.action, targetUid: request.targetUid };
  }

  return { begin, finish };
}

module.exports = { createAccountAdminTransactionAdapter };
