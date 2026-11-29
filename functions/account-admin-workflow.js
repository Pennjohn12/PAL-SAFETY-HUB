'use strict';

const crypto = require('crypto');
const { cleanRole, isActiveAdmin, isDisabledProfile, rolePayload } = require('./account-access-policy');

const ACTIONS = Object.freeze(['assign-role', 'disable', 'reenable']);
const ACCOUNT_STATES = Object.freeze(['active', 'role-change-pending', 'disable-pending', 'disabled', 'reenable-pending']);
const POLICY_VERSION = 2;

function boundedText(value, min, max) {
  const text = String(value || '').replace(/\s+/g, ' ').trim();
  return text.length >= min && text.length <= max ? text : '';
}

function normalizeRequest(input = {}) {
  const action = String(input.action || '').trim().toLowerCase();
  const targetUid = boundedText(input.targetUid, 1, 160);
  const reason = boundedText(input.reason, 5, 500);
  const idempotencyKey = String(input.idempotencyKey || '').trim();
  const nextRole = cleanRole(input.nextRole);
  if (!ACTIONS.includes(action) || !targetUid || !reason || !/^[A-Za-z0-9_-]{12,120}$/.test(idempotencyKey)) {
    throw new Error('Invalid account administration request.');
  }
  if (action === 'assign-role' || action === 'reenable') rolePayload(nextRole);
  return { action, targetUid, reason, idempotencyKey, nextRole: action === 'disable' ? '' : nextRole };
}

function requireActor({ auth, profile, effectiveAdmin = false } = {}) {
  if (!auth?.uid || auth.token?.email_verified !== true || isDisabledProfile(profile)
    || (!effectiveAdmin && !isActiveAdmin(profile))) {
    throw new Error('Verified active Admin required.');
  }
  return { uid: String(auth.uid), email: String(auth.token?.email || '').trim().toLowerCase() };
}

function requestFingerprint(actorUid, request) {
  return crypto.createHash('sha256').update(JSON.stringify({
    policyVersion: POLICY_VERSION,
    actorUid: String(actorUid || ''),
    targetUid: request.targetUid,
    action: request.action,
    nextRole: request.nextRole,
    reason: request.reason
  })).digest('hex');
}

function currentAccountState(profile = {}) {
  const explicit = String(profile.accountState || '').trim().toLowerCase();
  if (['role-change-pending', 'disable-pending', 'reenable-pending'].includes(explicit)) return explicit;
  if (explicit === 'disabled') return 'disabled';
  if (isDisabledProfile(profile)) return 'disabled';
  if (explicit === 'active') return 'active';
  return 'active';
}

function profileSecuritySnapshot(profile = {}) {
  return {
    uid: String(profile.uid || ''),
    email: String(profile.email || '').trim().toLowerCase(),
    role: cleanRole(profile.role || profile.accessLevel || 'employee'),
    accessLevel: cleanRole(profile.accessLevel || profile.role || 'employee'),
    admin: profile.admin === true,
    isAdmin: profile.isAdmin === true,
    disabled: profile.disabled === true,
    accountState: currentAccountState(profile)
  };
}

function pendingProfileUpdate(action, lock, oldRole) {
  if (!lock?.operationId || !Number.isFinite(Number(lock.version))) throw new Error('Account operation lock is required.');
  if (action === 'assign-role') return { disabled: true, accountState: 'role-change-pending', accountAdminLock: lock };
  if (action === 'disable') {
    return { disabled: true, accountState: 'disable-pending', previousActiveRole: cleanRole(oldRole), accountAdminLock: lock };
  }
  if (action === 'reenable') return { disabled: true, accountState: 'reenable-pending', accountAdminLock: lock };
  throw new Error('Unsupported account administration action.');
}

function finalProfileUpdate(action, newRole) {
  if (action === 'disable') return { disabled: true, accountState: 'disabled' };
  if (action === 'assign-role' || action === 'reenable') {
    return { ...rolePayload(newRole), disabled: false, accountState: 'active' };
  }
  throw new Error('Unsupported account administration action.');
}

function requireExactIdentity(profile, authUser, targetUid) {
  const snapshot = profileSecuritySnapshot(profile);
  const authEmail = String(authUser?.email || '').trim().toLowerCase();
  if (!authUser?.uid || authUser.uid !== targetUid || snapshot.uid !== targetUid
    || !authEmail || !snapshot.email || authEmail !== snapshot.email) throw new Error('Target identity mismatch.');
  return snapshot;
}

function requireOperationLock(profile, operationId, version) {
  const lock = profile?.accountAdminLock || {};
  if (lock.operationId !== operationId || Number(lock.version) !== Number(version)) {
    throw new Error('Account operation lock mismatch.');
  }
  return true;
}

function requirePendingOperation({ operation, requestFingerprint: fingerprint, profile, authUser, targetUid, operationId } = {}) {
  if (!operation || operation.requestFingerprint !== fingerprint || operation.policyVersion !== POLICY_VERSION) {
    throw new Error('Idempotency request mismatch.');
  }
  if (operation.status === 'complete') return 'complete';
  requireExactIdentity(profile, authUser, targetUid);
  requireOperationLock(profile, operationId, operation.operationVersion);
  if (JSON.stringify(profileSecuritySnapshot(profile)) !== JSON.stringify(operation.pendingSnapshot)) {
    throw new Error('Pending account state mismatch.');
  }
  return 'pending';
}

function requireFinishState({ operation, requestFingerprint: fingerprint, profile, authUser, targetUid, operationId } = {}) {
  if (!operation || operation.status !== 'pending' || operation.requestFingerprint !== fingerprint) {
    throw new Error('Operation state mismatch.');
  }
  requireExactIdentity(profile, authUser, targetUid);
  requireOperationLock(profile, operationId, operation.operationVersion);
  if (JSON.stringify(profileSecuritySnapshot(profile)) !== JSON.stringify(operation.pendingSnapshot)) {
    throw new Error('Stale account operation finish.');
  }
  return true;
}

function authorizeChange({ actor, targetProfile, targetAuth, request, activeAdminCount, targetEffectiveAdmin = false } = {}) {
  if (!actor?.uid || actor.uid === request?.targetUid) throw new Error('Self administration is not allowed.');
  if (!targetProfile || String(targetProfile.uid || request.targetUid) !== request.targetUid) {
    throw new Error('Target identity mismatch.');
  }
  const state = currentAccountState(targetProfile);
  if (request.action === 'assign-role') {
    if (targetAuth?.emailVerified !== true || targetAuth?.disabled === true) throw new Error('Target Auth account must be verified and active.');
    if (state !== 'active' || isDisabledProfile(targetProfile)) throw new Error('Disabled targets require re-enable.');
    const currentRole = cleanRole(targetProfile.role || targetProfile.accessLevel || 'employee');
    if ((currentRole === 'admin' || targetEffectiveAdmin) && request.nextRole !== 'admin' && Number(activeAdminCount) <= 1) {
      throw new Error('The final active Admin cannot be demoted.');
    }
    return { state, currentRole, roleReduction: currentRole === 'admin' || request.nextRole === 'employee' };
  }
  if (request.action === 'disable') {
    if (state !== 'active') throw new Error('Account is not active.');
    if ((isActiveAdmin(targetProfile) || targetEffectiveAdmin) && Number(activeAdminCount) <= 1) throw new Error('The final active Admin cannot be disabled.');
  }
  if (request.action === 'reenable' && !['disabled', 'disable-pending', 'reenable-pending'].includes(state)) {
    throw new Error('Account is not disabled.');
  }
  if (request.action === 'reenable' && targetAuth?.emailVerified !== true) throw new Error('Target Auth email must be verified before re-enable.');
  return { state, currentRole: cleanRole(targetProfile.role || targetProfile.accessLevel || 'employee'), roleReduction: false };
}

function auditRecord({ actor, targetProfile, request, oldRole, newRole, oldState, newState, correlationId } = {}) {
  return {
    actorUid: boundedText(actor?.uid, 1, 160),
    targetUid: boundedText(request?.targetUid, 1, 160),
    action: request?.action,
    oldRole: cleanRole(oldRole),
    newRole: cleanRole(newRole),
    oldState: String(oldState || '').slice(0, 40),
    newState: String(newState || '').slice(0, 40),
    reason: boundedText(request?.reason, 5, 500),
    correlationId: boundedText(correlationId || request?.idempotencyKey, 12, 120),
    targetEmailMasked: maskEmail(targetProfile?.email)
  };
}

function maskEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  const at = email.indexOf('@');
  if (at <= 0) return '';
  return `${email.slice(0, Math.min(2, at))}***${email.slice(at)}`;
}

async function runDisableSequence(steps) {
  await steps.denyProfile();
  await steps.disableAuth();
  await steps.revokeTokens();
  await steps.finishDisabled();
}

async function runReenableSequence(steps) {
  await steps.keepProfileDenied();
  await steps.enableAuth();
  await steps.revokeTokens();
  await steps.finishActive();
}

async function runRoleSequence(steps) {
  await steps.denyProfile();
  await steps.revokeTokens();
  await steps.finishActive();
}

function createAccountAdminCoordinator({ prepare, updateAuth, revokeTokens, finish }) {
  if (![prepare, updateAuth, revokeTokens, finish].every(item => typeof item === 'function')) {
    throw new Error('Account coordinator dependencies are required.');
  }
  return async function coordinate({ auth, data, action }) {
    const context = await prepare(auth, data, action);
    const plan = context?.prepared?.executionPlan;
    if (!Array.isArray(plan)) throw new Error('Privileged lifecycle plan is required.');
    if (context?.request?.action !== action) throw new Error('Privileged lifecycle action mismatch.');
    if (!['pending', 'complete'].includes(context.prepared.status)
        || context.prepared.revokeRequired !== true) throw new Error('Privileged lifecycle revocation is required.');
    if (context.prepared.status === 'complete') {
      if (plan.length !== 0) throw new Error('Completed lifecycle plan is invalid.');
      const result = context.prepared.result;
      if (!result || typeof result !== 'object' || Array.isArray(result)
          || Object.keys(result).sort().join('|') !== ['action','finalState','status','targetUid'].sort().join('|')
          || result.status !== 'complete' || result.action !== action
          || result.targetUid !== context.request.targetUid
          || result.finalState !== (action === 'disable' ? 'disabled' : 'active')) {
        throw new Error('Completed lifecycle result is invalid.');
      }
      return { status: 'complete', action, targetUid: context.request.targetUid,
        finalState: result.finalState, duplicate: true };
    }
    const allowed = {
      'assign-role': [['deny-profile','revoke-tokens','finish-active'], ['revoke-tokens','finish-active']],
      disable: [['deny-profile','disable-auth','revoke-tokens','finish-disabled'],
        ['disable-auth','revoke-tokens','finish-disabled'], ['revoke-tokens','finish-disabled']],
      reenable: [['keep-profile-denied','enable-auth','revoke-tokens','finish-active'],
        ['enable-auth','revoke-tokens','finish-active'], ['revoke-tokens','finish-active']]
    };
    if (!allowed[action]?.some(candidate => JSON.stringify(candidate) === JSON.stringify(plan))) {
      throw new Error('Privileged lifecycle plan is invalid.');
    }
    for (const step of plan) {
      if (step === 'deny-profile' || step === 'keep-profile-denied') continue;
      if (step === 'disable-auth') await updateAuth(context.request.targetUid, { disabled: true });
      else if (step === 'enable-auth') await updateAuth(context.request.targetUid, { disabled: false });
      else if (step === 'revoke-tokens') await revokeTokens(context.request.targetUid);
      else if (step === 'finish-disabled') return finish(context, 'disabled');
      else if (step === 'finish-active') return finish(context, 'active');
    }
    throw new Error('Privileged lifecycle plan did not finish.');
  };
}

module.exports = {
  ACCOUNT_STATES,
  ACTIONS,
  POLICY_VERSION,
  auditRecord,
  authorizeChange,
  createAccountAdminCoordinator,
  currentAccountState,
  finalProfileUpdate,
  maskEmail,
  normalizeRequest,
  pendingProfileUpdate,
  profileSecuritySnapshot,
  requestFingerprint,
  requireExactIdentity,
  requireFinishState,
  requireOperationLock,
  requirePendingOperation,
  requireActor,
  runDisableSequence,
  runReenableSequence,
  runRoleSequence
};
