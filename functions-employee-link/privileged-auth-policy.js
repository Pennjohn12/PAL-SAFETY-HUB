'use strict';

const PRIVILEGED_ROLES = new Set(['admin', 'office']);
const DEFAULT_FRESH_MFA_SECONDS = 300;
const MAX_CLOCK_SKEW_SECONDS = 30;

function deny(message) {
  const error = new Error(message);
  error.code = 'permission-denied';
  throw error;
}

function exactUid(value) {
  const uid = typeof value === 'string' ? value : '';
  if (!/^[A-Za-z0-9:_-]{1,128}$/.test(uid)) deny('Verified privileged identity is required.');
  return uid;
}

function exactEpoch(value, message) {
  if (!Number.isSafeInteger(value) || value < 0) deny(message);
  return value;
}

function exactEmail(value) {
  if (typeof value !== 'string' || value.length < 3 || value.length > 254 || value !== value.trim()
    || value !== value.toLowerCase() || /\s/.test(value)) deny('Verified privileged identity is required.');
  const parts = value.split('@');
  if (parts.length !== 2 || !parts[0] || parts[0].length > 64 || !parts[1] || parts[1].length > 253
    || !/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1])) {
    deny('Verified privileged identity is required.');
  }
  return value;
}

function activeRole(profile, uid) {
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) deny('Verified privileged identity is required.');
  const role = profile.role;
  if (profile.uid !== uid || !PRIVILEGED_ROLES.has(role) || profile.accessLevel !== role
    || (Object.hasOwn(profile, 'disabled') && profile.disabled !== false)
    || (Object.hasOwn(profile, 'status') && profile.status !== 'active')
    || (Object.hasOwn(profile, 'accountState') && profile.accountState !== 'active')) {
    deny('Verified active privileged role is required.');
  }
  return role;
}

function validAfterSeconds(value) {
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || milliseconds < 0) deny('Current session status is unavailable.');
  return Math.floor(milliseconds / 1000);
}

function currentEnrollment(user, token) {
  const factorType = token?.firebase?.sign_in_second_factor;
  const factorUid = token?.firebase?.second_factor_identifier;
  if (typeof factorType !== 'string' || !factorType || factorType.length > 80
    || typeof factorUid !== 'string' || !factorUid || factorUid.length > 128) {
    deny('Fresh multi-factor authentication is required.');
  }
  const factors = user?.multiFactor?.enrolledFactors;
  if (!Array.isArray(factors) || factors.length === 0 || factors.length > 20) {
    deny('Current multi-factor enrollment is required.');
  }
  const match = factors.find(factor => factor && factor.uid === factorUid && factor.factorId === factorType);
  if (!match) deny('Current multi-factor enrollment does not match this session.');
  return Object.freeze({ factorType, factorUid });
}

function createPrivilegedAuthPolicy({ readProfile, authApi, nowSeconds = () => Math.floor(Date.now() / 1000),
  freshMfaSeconds = DEFAULT_FRESH_MFA_SECONDS, verifyInitialSetupProvenance } = {}) {
  if (typeof readProfile !== 'function' || typeof authApi?.getUser !== 'function' || typeof nowSeconds !== 'function') {
    throw new Error('Privileged authentication dependencies are required.');
  }
  if (!Number.isSafeInteger(freshMfaSeconds) || freshMfaSeconds < 60 || freshMfaSeconds > 900) {
    throw new Error('Fresh MFA window must be between 60 and 900 seconds.');
  }
  const requestEvidence = new WeakMap();

  async function verify(request) {
    if (!request || typeof request !== 'object') deny('Verified privileged identity is required.');
    if (requestEvidence.has(request)) return requestEvidence.get(request);
    const pending = (async () => {
      const uid = exactUid(request.auth?.uid);
      const token = request.auth?.token;
      if (!token || token.email_verified !== true) deny('Verified privileged identity is required.');
      let profile;
      let user;
      try { [profile, user] = await Promise.all([readProfile(uid), authApi.getUser(uid)]); }
      catch { deny('Current privileged account evidence is unavailable.'); }
      const role = activeRole(profile, uid);
      if (!user || user.uid !== uid || user.disabled !== false || user.emailVerified !== true) {
        deny('Current active Authentication account is required.');
      }
      const tokenEmail = exactEmail(token.email);
      if (exactEmail(profile.email) !== tokenEmail || exactEmail(user.email) !== tokenEmail) {
        deny('Verified privileged identity is required.');
      }
      const authTime = exactEpoch(token.auth_time, 'Valid authentication time is required.');
      const issuedAt = exactEpoch(token.iat, 'Valid token issue time is required.');
      let nowValue;
      try { nowValue = nowSeconds(); }
      catch { deny('Current privileged account evidence is unavailable.'); }
      const now = exactEpoch(nowValue, 'Current server time is unavailable.');
      if (issuedAt < authTime || issuedAt > now + MAX_CLOCK_SKEW_SECONDS || authTime > now + MAX_CLOCK_SKEW_SECONDS) {
        deny('Authentication time is invalid.');
      }
      if (authTime < validAfterSeconds(user.tokensValidAfterTime)) deny('This session has been revoked.');
      const factor = currentEnrollment(user, token);
      const ageSeconds = Math.max(0, now - authTime);
      return Object.freeze({ uid, email: tokenEmail, role, factorType: factor.factorType,
        factorUid: factor.factorUid, authTime, ageSeconds });
    })();
    requestEvidence.set(request, pending);
    return pending;
  }

  async function requireInitialSmsSetup(request) {
    if (!request || typeof request !== 'object') deny('Verified privileged identity is required.');
    const uid = exactUid(request.auth?.uid);
    const token = request.auth?.token;
    if (!token || token.email_verified !== true || !token.firebase
      || typeof token.firebase !== 'object' || Array.isArray(token.firebase)
      || token.firebase.sign_in_provider !== 'password'
      || Object.hasOwn(token.firebase, 'sign_in_second_factor')
      || Object.hasOwn(token.firebase, 'second_factor_identifier')) {
      deny('Initial first-factor session is required.');
    }
    const tokenEmail = exactEmail(token.email);
    const authTime = exactEpoch(token.auth_time, 'Valid authentication time is required.');
    const issuedAt = exactEpoch(token.iat, 'Valid token issue time is required.');
    const checkTime = () => {
      let value;
      try { value = nowSeconds(); }
      catch { deny('Current privileged account evidence is unavailable.'); }
      const now = exactEpoch(value, 'Current server time is unavailable.');
      if (issuedAt < authTime || issuedAt > now + MAX_CLOCK_SKEW_SECONDS
        || authTime > now + MAX_CLOCK_SKEW_SECONDS || Math.max(0, now - authTime) > 300) {
        deny('Recent first-factor authentication is required.');
      }
    };
    const checkCurrent = (profile, user) => {
      const role = activeRole(profile, uid);
      if (profile.disabled !== false || profile.accountState !== 'active'
        || !user || user.uid !== uid || user.disabled !== false || user.emailVerified !== true
        || Object.hasOwn(user, 'multiFactor') || user.multiFactor !== undefined) {
        deny('Current initial setup account is required.');
      }
      if (exactEmail(profile.email) !== tokenEmail || exactEmail(user.email) !== tokenEmail) {
        deny('Verified privileged identity is required.');
      }
      if (authTime < validAfterSeconds(user.tokensValidAfterTime)) deny('This session has been revoked.');
      return role;
    };
    const readCurrent = async () => {
      try { return await Promise.all([readProfile(uid), authApi.getUser(uid)]); }
      catch { deny('Current privileged account evidence is unavailable.'); }
    };
    checkTime();
    const [profile, user] = await readCurrent();
    const role = checkCurrent(profile, user);
    if (typeof verifyInitialSetupProvenance !== 'function') deny('Initial setup provenance is unavailable.');
    let initial;
    try { initial = await verifyInitialSetupProvenance({ uid, role, email: tokenEmail }); }
    catch { deny('Initial setup provenance is unavailable.'); }
    if (initial !== true) deny('Initial setup provenance is unavailable.');
    checkTime();
    const [currentProfile, currentUser] = await readCurrent();
    if (checkCurrent(currentProfile, currentUser) !== role) deny('Current initial setup account is required.');
    checkTime();
    return Object.freeze({ uid, role, emailVerified: true, firstFactorRecent: true, setupOnly: true });
  }

  return Object.freeze({
    requireInitialSmsSetup,
    async requirePrivilegedActor(request) { return verify(request); },
    async requireAdminAuthority(request) {
      const evidence = await verify(request);
      if (evidence.role !== 'admin') deny('Current Admin authority is required.');
      return evidence;
    },
    async requireFreshMfa(request) {
      const evidence = await verify(request);
      if (evidence.ageSeconds > freshMfaSeconds) deny('Fresh multi-factor authentication is required.');
      return evidence;
    }
  });
}

module.exports = { DEFAULT_FRESH_MFA_SECONDS, MAX_CLOCK_SKEW_SECONDS, createPrivilegedAuthPolicy };
