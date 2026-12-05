'use strict';

const ASSIGNABLE_ROLES = Object.freeze(['employee', 'foreman', 'supervisor', 'office', 'admin']);
const ROLE_TRANSITIONS = Object.freeze({
  employee: ASSIGNABLE_ROLES,
  foreman: ASSIGNABLE_ROLES,
  supervisor: ASSIGNABLE_ROLES,
  office: ASSIGNABLE_ROLES,
  admin: ASSIGNABLE_ROLES
});

function cleanRole(value) {
  return String(value || '').trim().toLowerCase();
}

function isDisabledProfile(profile = {}) {
  return (Object.hasOwn(profile, 'disabled') && profile.disabled !== false)
    || cleanRole(profile.role) === 'disabled'
    || cleanRole(profile.accessLevel) === 'disabled'
    || (Object.hasOwn(profile, 'status') && profile.status !== 'active')
    || (Object.hasOwn(profile, 'accountState') && profile.accountState !== 'active');
}

function isActiveAdmin(profile = {}) {
  if (isDisabledProfile(profile)) return false;
  if ((Object.hasOwn(profile, 'role') && typeof profile.role !== 'string')
      || (Object.hasOwn(profile, 'accessLevel') && typeof profile.accessLevel !== 'string')) return false;
  const role = cleanRole(profile.role);
  const accessLevel = cleanRole(profile.accessLevel);
  if (Object.hasOwn(profile, 'role') && Object.hasOwn(profile, 'accessLevel')
      && role !== accessLevel) return false;
  return profile.admin === true
    || profile.isAdmin === true
    || ['admin', 'administrator', 'owner'].includes(role)
    || ['admin', 'owner'].includes(accessLevel);
}

function registrationProfile({ uid, email, name } = {}) {
  const cleanUid = String(uid || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!cleanUid || !cleanEmail) throw new Error('Registration identity is required.');
  return {
    uid: cleanUid,
    email: cleanEmail,
    name: String(name || '').trim().slice(0, 120),
    role: 'employee',
    accessLevel: 'employee',
    admin: false,
    isAdmin: false,
    disabled: false,
    registrationProvenance: 'self-service-v1'
  };
}

function rolePayload(role) {
  const value = cleanRole(role);
  if (!ASSIGNABLE_ROLES.includes(value)) throw new Error('Unsupported PAL access role.');
  return {
    role: value,
    accessLevel: value,
    admin: value === 'admin',
    isAdmin: value === 'admin',
    disabled: false
  };
}

function mayAdministerRole({ actorAuth, actorProfile, actorUid, targetProfile, targetUid, nextRole,
  activeAdminCount, reason, idempotencyKey } = {}) {
  if (actorAuth?.emailVerified !== true) return false;
  if (!isActiveAdmin(actorProfile)) return false;
  if (!String(actorUid || '').trim() || !String(targetUid || '').trim()) return false;
  if (actorUid === targetUid) return false;
  if (isDisabledProfile(targetProfile)) return false;
  const currentRole = cleanRole(targetProfile?.role || targetProfile?.accessLevel || 'employee');
  const requestedRole = cleanRole(nextRole);
  if (!ROLE_TRANSITIONS[currentRole]?.includes(requestedRole)) return false;
  if (currentRole === 'admin' && requestedRole !== 'admin' && Number(activeAdminCount) <= 1) return false;
  const cleanReason = String(reason || '').trim();
  const cleanKey = String(idempotencyKey || '').trim();
  return cleanReason.length >= 5 && cleanReason.length <= 500
    && /^[A-Za-z0-9_-]{12,120}$/.test(cleanKey);
}

module.exports = {
  ASSIGNABLE_ROLES,
  ROLE_TRANSITIONS,
  cleanRole,
  isActiveAdmin,
  isDisabledProfile,
  mayAdministerRole,
  registrationProfile,
  rolePayload
};
