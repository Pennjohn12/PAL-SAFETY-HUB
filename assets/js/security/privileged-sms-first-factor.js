// Unimported local first-factor seam. The caller supplies SDK bindings and an
// in-memory credential provider; this module neither collects nor stores credentials.
function deny() {
  const error = new Error('Privileged SMS MFA setup is unavailable.');
  error.code = 'failed-precondition';
  throw error;
}

export function createPrivilegedSmsFirstFactorProvider({auth,sdk,acquireCredential,
  now = () => Math.floor(Date.now() / 1000)} = {}) {
  if (!auth || typeof auth !== 'object' || !sdk
    || typeof sdk.reauthenticateWithCredential !== 'function'
    || typeof sdk.getIdTokenResult !== 'function' || typeof now !== 'function') deny();
  const credentialSource = typeof acquireCredential === 'function' ? acquireCredential : async () => deny();
  return async function reauthenticateFirstFactor({auth:givenAuth,user,uid,flowId,isOwned} = {}) {
    if (givenAuth !== auth || auth.currentUser !== user || user?.uid !== uid
      || !Number.isSafeInteger(flowId) || flowId < 0 || typeof isOwned !== 'function') deny();
    function requireCurrentFlow() {
      let owned;
      try { owned=isOwned(); } catch { deny(); }
      if (owned !== true || auth.currentUser !== user || user?.uid !== uid) deny();
    }
    requireCurrentFlow();
    let credential;
    try { credential = await credentialSource({user,flowId}); }
    catch { deny(); }
    let result, token;
    try {
      // A credential prompt can finish after its owning flow is canceled even
      // when the same account is still current. Do not start a new SDK effect.
      requireCurrentFlow();
      if (!credential) deny();
      result = await sdk.reauthenticateWithCredential(user,credential);
      requireCurrentFlow();
      if (result?.user !== user
        || result.operationType !== 'reauthenticate') deny();
      credential = null;
      token = await sdk.getIdTokenResult(user,true);
    } catch { deny(); }
    finally { credential = null; }
    // This does not cancel or claim to undo an already-started provider call.
    requireCurrentFlow();
    if (token?.claims?.firebase?.sign_in_second_factor !== undefined
      || token?.claims?.firebase?.second_factor_identifier !== undefined) deny();
    let current;
    try { current=now(); } catch { deny(); }
    const authTime=token?.claims?.auth_time;
    if (!Number.isSafeInteger(authTime) || !Number.isSafeInteger(current) || current < 1
      || authTime > current + 30 || current - authTime > 300) deny();
    return result; // Actual SDK UserCredential; adapter checks exact user object again.
  };
}
