const FEATURES = new Set(['new-hire-intake', 'orientation-only']);
function fail(message) { throw new Error(message); }
function exactOwnership(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== 'actorUid|feature|intakeId|ownershipKey') fail('SMS browser ownership is invalid.');
  if (typeof value.actorUid !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value.actorUid)
    || !FEATURES.has(value.feature) || typeof value.intakeId !== 'string' || !/^[A-Za-z0-9_-]{8,180}$/.test(value.intakeId)
    || value.ownershipKey !== `${value.actorUid}|${value.feature}|${value.intakeId}`) fail('SMS browser ownership is invalid.');
  return Object.freeze({ actorUid: value.actorUid, feature: value.feature, intakeId: value.intakeId, ownershipKey: value.ownershipKey });
}
function exactOptions(value) {
  if (value === undefined) return Object.freeze({});
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => key !== 'signal')) fail('SMS browser coordination options are invalid.');
    if (!Object.hasOwn(value, 'signal')) return Object.freeze({});
    const signal = value.signal;
    const addEventListener = signal?.addEventListener;
    const removeEventListener = signal?.removeEventListener;
    const aborted = signal?.aborted;
    if (!signal || typeof addEventListener !== 'function' || typeof removeEventListener !== 'function' || typeof aborted !== 'boolean') fail('SMS browser coordination options are invalid.');
    return Object.freeze({ signal, addEventListener, removeEventListener, aborted });
  } catch { throw new Error('SMS browser coordination options are invalid.'); }
}
function exactToken(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(value)) fail('SMS browser lease is invalid.');
  return value;
}

export function createSmsBrowserCoordination({ locks, digestHex, createLeaseToken } = {}) {
  if (!locks || typeof locks.request !== 'function' || typeof digestHex !== 'function' || typeof createLeaseToken !== 'function') throw new Error('SMS browser coordination dependencies are required.');
  const active = new Map();
  const issuedTokens = new Set();
  async function acquire(rawOwnership, rawOptions) {
    const ownership = exactOwnership(rawOwnership); const options = exactOptions(rawOptions);
    let lockDigest;
    try { lockDigest = await digestHex(ownership.ownershipKey); } catch { throw new Error('SMS browser coordination unavailable.'); }
    if (typeof lockDigest !== 'string' || !/^[0-9a-f]{64}$/.test(lockDigest)) throw new Error('SMS browser coordination unavailable.');
    const lockName = `pal.sms.coordination.v1.${lockDigest}`;
    if (active.has(lockName)) throw new Error('SMS browser coordination already active.');
    if (options.aborted) throw new Error('SMS browser coordination cancelled.');
    let token;
    try { token = exactToken(createLeaseToken()); } catch { throw new Error('SMS browser lease unavailable.'); }
    if (issuedTokens.has(token)) throw new Error('SMS browser lease unavailable.');
    issuedTokens.add(token);
    let releaseLock;
    let removeAbortListener = () => {};
    let resolveAcquired; let rejectAcquired;
    let acquired = false; let cancelled = false;
    const acquiredPromise = new Promise((resolve, reject) => { resolveAcquired = resolve; rejectAcquired = reject; });
    let requestPromise;
    const safeRemoveAbortListener = () => {
      try { removeAbortListener(); return true; } catch { return false; }
    };
    const abort = () => {
      cancelled = true;
      const removed = safeRemoveAbortListener();
      rejectAcquired(new Error(removed ? 'SMS browser coordination cancelled.' : 'SMS browser coordination unavailable.'));
      if (releaseLock) releaseLock();
    };
    try {
      if (options.signal) {
        options.addEventListener.call(options.signal, 'abort', abort, { once: true });
        removeAbortListener = () => {
          options.removeEventListener.call(options.signal, 'abort', abort);
          removeAbortListener = () => {};
        };
      }
      requestPromise = locks.request(lockName, { mode: 'exclusive', signal: options.signal }, async lock => {
        if (!lock || typeof lock !== 'object' || lock.name !== lockName || lock.mode !== 'exclusive') {
          safeRemoveAbortListener(); rejectAcquired(new Error('SMS browser coordination unavailable.')); return;
        }
        if (cancelled) { safeRemoveAbortListener(); return; }
        acquired = true;
        if (!safeRemoveAbortListener()) { rejectAcquired(new Error('SMS browser coordination unavailable.')); return; }
        const record = { token, ownership, releaseLock: null, cleanup: () => removeAbortListener() }; active.set(lockName, record);
        let finish;
        const held = new Promise(resolve => { finish = resolve; });
        releaseLock = () => { if (finish) { const done = finish; finish = null; done(); } }; record.releaseLock = releaseLock;
        resolveAcquired(Object.freeze({ granted: true, leaseToken: token }));
        await held;
        active.delete(lockName);
      });
      if (!requestPromise || typeof requestPromise.then !== 'function') throw new Error('malformed');
      requestPromise.catch(() => { if (!acquired) rejectAcquired(new Error('SMS browser coordination unavailable.')); });
    } catch { safeRemoveAbortListener(); throw new Error('SMS browser coordination unavailable.'); }
    try { return await acquiredPromise; } catch (error) {
      if (error?.message === 'SMS browser coordination cancelled.') throw error;
      throw new Error('SMS browser coordination unavailable.');
    }
  }
  async function release(rawOwnership) {
    const value = rawOwnership && typeof rawOwnership === 'object' ? rawOwnership : null;
    if (!value || !Object.hasOwn(value, 'leaseToken')) throw new Error('SMS browser lease unavailable.');
    if (Object.keys(value).sort().join('|') !== 'actorUid|feature|intakeId|leaseToken|ownershipKey') throw new Error('SMS browser lease unavailable.');
    const ownership = exactOwnership({ actorUid:value.actorUid, feature:value.feature, intakeId:value.intakeId, ownershipKey:value.ownershipKey }); const token = exactToken(value.leaseToken);
    let digest; try { digest = await digestHex(ownership.ownershipKey); } catch { throw new Error('SMS browser coordination unavailable.'); }
    if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Error('SMS browser coordination unavailable.');
    const lockName = `pal.sms.coordination.v1.${digest}`; const current = active.get(lockName);
    if (!current || current.token !== token || current.ownership.ownershipKey !== ownership.ownershipKey) throw new Error('SMS browser lease unavailable.');
    active.delete(lockName);
    let cleanupFailed = false;
    try { current.cleanup(); } catch { cleanupFailed = true; }
    let releaseFailed = false;
    try { current.releaseLock(); } catch { releaseFailed = true; }
    if (cleanupFailed) throw new Error('SMS browser lease release unavailable.');
    if (releaseFailed) throw new Error('SMS browser lease release unavailable.');
  }
  return Object.freeze({ acquire, release });
}
