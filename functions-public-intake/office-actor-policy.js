'use strict';

function clean(value) { return String(value || '').trim().toLowerCase(); }

function deny() {
  const error = new Error('PAL Office or Admin access is required.');
  error.code = 'permission-denied';
  throw error;
}

function authorizeOfficeActor({ auth, profile } = {}) {
  if (typeof auth?.uid !== 'string' || !auth.uid.trim()
      || auth.token?.email_verified !== true || typeof auth.token?.email !== 'string'
      || !profile || typeof profile !== 'object' || Array.isArray(profile)) deny();
  const tokenEmail = clean(auth.token?.email);
  const hasUid = Object.hasOwn(profile, 'uid');
  const hasEmail = Object.hasOwn(profile, 'email');
  const hasRole = Object.hasOwn(profile, 'role');
  const hasAccessLevel = Object.hasOwn(profile, 'accessLevel');
  if ((hasUid && typeof profile.uid !== 'string') || (hasEmail && typeof profile.email !== 'string')
      || (hasRole && typeof profile.role !== 'string')
      || (hasAccessLevel && typeof profile.accessLevel !== 'string')) deny();
  const profileUid = hasUid ? profile.uid.trim() : '';
  const profileEmail = hasEmail ? clean(profile.email) : '';
  const role = hasRole ? clean(profile.role) : '';
  const accessLevel = hasAccessLevel ? clean(profile.accessLevel) : '';
  const privileged = value => value === 'office' || value === 'admin';
  if (!tokenEmail || (hasUid && (!profileUid || profileUid !== auth.uid))
      || (hasEmail && (!profileEmail || profileEmail !== tokenEmail))
      || (Object.hasOwn(profile, 'disabled') && profile.disabled !== false)
      || role === 'disabled' || accessLevel === 'disabled'
      || (Object.hasOwn(profile, 'status') && profile.status !== 'active')
      || (Object.hasOwn(profile, 'accountState') && profile.accountState !== 'active')
      || (!hasRole && !hasAccessLevel) || (hasRole && !privileged(role))
      || (hasAccessLevel && !privileged(accessLevel))
      || (hasRole && hasAccessLevel && role !== accessLevel)) deny();
  const effectiveRole = hasRole ? role : accessLevel;
  return Object.freeze({ uid: auth.uid, email: tokenEmail, role: effectiveRole,
    sensitiveVaultAccess: profile.sensitiveVaultAccess === true });
}

module.exports = { authorizeOfficeActor };
