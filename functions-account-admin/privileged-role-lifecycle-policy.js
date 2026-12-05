'use strict';

const ACTIONS = Object.freeze(['assign-role', 'disable', 'reenable']);
const ROLES = Object.freeze(['employee', 'foreman', 'supervisor', 'office', 'admin']);
const PRIVILEGED_ROLES = new Set(['office', 'admin']);
const SUPPORTED_FACTORS = new Set(['phone', 'totp']);
const MAX_FRESH_MFA_SECONDS = 300;
const MODES = Object.freeze(['new', 'recovery']);

function deny() {
  const error = new Error('Privileged account change denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function uid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny();
  return value;
}
function role(value) { if (!ROLES.includes(value)) deny(); return value; }
function bool(value) { if (typeof value !== 'boolean') deny(); return value; }
function positiveInteger(value) { if (!Number.isSafeInteger(value) || value < 1) deny(); return value; }
function boundedCount(value) { if (!Number.isSafeInteger(value) || value < 0 || value > 499) deny(); return value; }
function operationId(value) { if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny(); return value; }

function enrollment(value) {
  exactKeys(value, ['uid', 'factorId']);
  uid(value.uid);
  if (!SUPPORTED_FACTORS.has(value.factorId)) deny();
  return value;
}
function enrollments(value) {
  if (!Array.isArray(value) || value.length > 20) deny();
  const seen = new Set();
  for (const item of value) {
    enrollment(item);
    if (seen.has(item.uid)) deny();
    seen.add(item.uid);
  }
  return value;
}
function exactLock(value) {
  if (value === null) return null;
  exactKeys(value, ['operationId', 'version']);
  operationId(value.operationId); positiveInteger(value.version);
  return value;
}

function requireFreshAdmin(actor) {
  exactKeys(actor, ['uid', 'role', 'accessLevel', 'accountState', 'profileDisabled', 'authUid', 'authDisabled',
    'emailVerified', 'authAgeSeconds', 'sessionRevoked', 'sessionFactor', 'currentEnrollments']);
  uid(actor.uid); uid(actor.authUid);
  if (actor.uid !== actor.authUid || actor.role !== 'admin' || actor.accessLevel !== 'admin'
      || actor.accountState !== 'active' || bool(actor.profileDisabled) || bool(actor.authDisabled)
      || !bool(actor.emailVerified) || bool(actor.sessionRevoked)
      || !Number.isSafeInteger(actor.authAgeSeconds) || actor.authAgeSeconds < 0
      || actor.authAgeSeconds > MAX_FRESH_MFA_SECONDS) deny();
  enrollment(actor.sessionFactor);
  const current = enrollments(actor.currentEnrollments);
  if (!current.some(item => item.uid === actor.sessionFactor.uid
      && item.factorId === actor.sessionFactor.factorId)) deny();
  return actor.uid;
}

function validateTarget(target) {
  exactKeys(target, ['uid', 'authUid', 'currentRole', 'accountState', 'profileDisabled', 'authDisabled',
    'emailVerified', 'currentEnrollments', 'operationLock']);
  uid(target.uid); uid(target.authUid);
  if (target.uid !== target.authUid) deny();
  role(target.currentRole); bool(target.profileDisabled); bool(target.authDisabled); bool(target.emailVerified);
  enrollments(target.currentEnrollments); exactLock(target.operationLock);
  if (!['active', 'role-change-pending', 'disable-pending', 'disabled', 'reenable-pending'].includes(target.accountState)) deny();
  return target;
}

function validateOperation(operation) {
  exactKeys(operation, ['operationId', 'actorUid', 'targetUid', 'action', 'nextRole', 'status',
    'operationVersion', 'revokeRequired']);
  operationId(operation.operationId); uid(operation.actorUid); uid(operation.targetUid);
  if (!ACTIONS.includes(operation.action) || !['pending', 'complete'].includes(operation.status)
      || operation.revokeRequired !== true) deny();
  positiveInteger(operation.operationVersion);
  if (operation.action === 'disable') { if (operation.nextRole !== '') deny(); }
  else role(operation.nextRole);
  return operation;
}

function authorizePrivilegedRoleLifecycle(input) {
  try {
    exactKeys(input, ['mode', 'action', 'actor', 'target', 'nextRole', 'otherActiveAdminCount', 'operation']);
    if (!MODES.includes(input.mode) || !ACTIONS.includes(input.action)) deny();
    const actorUid = requireFreshAdmin(input.actor);
    const target = validateTarget(input.target);
    if (actorUid === target.uid) deny();
    const nextRole = input.action === 'disable' ? input.nextRole === '' ? '' : deny() : role(input.nextRole);
    const otherActiveAdminCount = boundedCount(input.otherActiveAdminCount);
    const reducesAdmin = target.currentRole === 'admin'
      && (input.action === 'disable' || (input.action === 'assign-role' && nextRole !== 'admin'));
    if (reducesAdmin && otherActiveAdminCount < 1) deny();
    const targetMfaRequired = (input.action === 'assign-role' || input.action === 'reenable')
      && PRIVILEGED_ROLES.has(nextRole);
    if (targetMfaRequired && (!target.emailVerified || (target.authDisabled && input.action === 'assign-role')
      || target.currentEnrollments.length === 0)) deny();

    if (input.mode === 'new') {
      if (input.operation !== null || target.operationLock !== null) deny();
      if (input.action === 'assign-role') {
        if (target.accountState !== 'active' || target.profileDisabled || target.authDisabled
            || !target.emailVerified || target.currentRole === nextRole) deny();
      } else if (input.action === 'disable') {
        if (target.accountState !== 'active' || target.profileDisabled || target.authDisabled) deny();
      } else if (target.accountState !== 'disabled' || !target.profileDisabled
          || !target.authDisabled || !target.emailVerified) deny();
    } else {
      const operation = validateOperation(input.operation);
      if (operation.actorUid !== actorUid || operation.targetUid !== target.uid || operation.action !== input.action
          || operation.nextRole !== nextRole) deny();
      if (operation.status === 'complete') {
        const completedStateMatches = input.action === 'disable'
          ? target.accountState === 'disabled' && target.profileDisabled && target.authDisabled
          : target.accountState === 'active' && !target.profileDisabled && !target.authDisabled
            && target.emailVerified && target.currentRole === nextRole;
        if (target.operationLock !== null || !completedStateMatches) deny();
        return Object.freeze({ allowed: true, code: 'COMPLETED_REPLAY', duplicate: true,
          targetMfaRequired: PRIVILEGED_ROLES.has(nextRole), steps: Object.freeze([]) });
      }
      const lock = target.operationLock;
      const expectedState = input.action === 'assign-role' ? 'role-change-pending'
        : input.action === 'disable' ? 'disable-pending' : 'reenable-pending';
      if (!lock || lock.operationId !== operation.operationId || lock.version !== operation.operationVersion
          || target.accountState !== expectedState || target.profileDisabled !== true) deny();
    }

    let steps;
    if (input.action === 'assign-role') {
      steps = input.mode === 'new' ? ['deny-profile', 'revoke-tokens', 'finish-active']
        : ['revoke-tokens', 'finish-active'];
    } else if (input.action === 'disable') {
      steps = input.mode === 'new' ? ['deny-profile', 'disable-auth', 'revoke-tokens', 'finish-disabled']
        : target.authDisabled ? ['revoke-tokens', 'finish-disabled']
          : ['disable-auth', 'revoke-tokens', 'finish-disabled'];
    } else {
      steps = input.mode === 'new' ? ['keep-profile-denied', 'enable-auth', 'revoke-tokens', 'finish-active']
        : target.authDisabled ? ['enable-auth', 'revoke-tokens', 'finish-active']
          : ['revoke-tokens', 'finish-active'];
    }
    return Object.freeze({ allowed: true, code: 'PRIVILEGED_LIFECYCLE_ALLOWED', duplicate: false,
      targetMfaRequired, steps: Object.freeze(steps) });
  } catch { deny(); }
}

module.exports = { MAX_FRESH_MFA_SECONDS, authorizePrivilegedRoleLifecycle };
