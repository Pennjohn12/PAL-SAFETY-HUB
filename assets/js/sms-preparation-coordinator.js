const FEATURES = new Set(['new-hire-intake', 'orientation-only']);
const CLASSIFICATIONS = new Set(['terminal-success', 'terminal-rejection', 'ambiguous']);

function deny(message = 'SMS preparation coordination denied.') { throw new Error(message); }
function exactIntent(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).sort().join('|') !== 'feature|intakeId') deny();
  if (!FEATURES.has(value.feature) || typeof value.intakeId !== 'string' || !/^[A-Za-z0-9_-]{8,180}$/.test(value.intakeId)) deny();
  return Object.freeze({ feature: value.feature, intakeId: value.intakeId });
}
function exactCoordination(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !['granted', 'granted|leaseToken'].includes(Object.keys(value).sort().join('|'))
    || value.granted !== true) deny('Another sender owns this SMS request.');
  if (Object.hasOwn(value, 'leaseToken') && (typeof value.leaseToken !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(value.leaseToken))) deny('SMS coordination lease is unavailable.');
  return Object.freeze(Object.hasOwn(value, 'leaseToken') ? { granted: true, leaseToken: value.leaseToken } : { granted: true });
}
function exactRequest(value, actor) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== 'createdAt|requestId|status|storageKey'
    || typeof value.storageKey !== 'string' || value.storageKey !== `pal.sms.request.v1.${actor}.${value.storageKey.split('.').at(-1)}`
    || !/^pal\.sms\.request\.v1\.[A-Za-z0-9:_-]{1,128}\.[0-9a-f]{64}$/.test(value.storageKey)
    || typeof value.requestId !== 'string' || !/^[0-9a-f]{32}$/.test(value.requestId)
    || value.status !== 'pending' || !Number.isSafeInteger(value.createdAt) || value.createdAt < 0) deny('SMS coordinator retry state unavailable.');
  return Object.freeze({ createdAt: value.createdAt, requestId: value.requestId, status: value.status, storageKey: value.storageKey });
}
function exactClassification(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join('|') !== 'classification'
    || !CLASSIFICATIONS.has(value.classification)) deny('SMS outcome classification is unavailable.');
  return value.classification;
}

export function createSmsPreparationCoordinator({ retryStore, actorUid, prepare, classifyOutcome, coordination, createRequestId } = {}) {
  if (!retryStore || typeof retryStore.getOrCreate !== 'function' || typeof retryStore.clearCaptured !== 'function'
    || typeof actorUid !== 'function' || typeof prepare !== 'function'
    || typeof classifyOutcome !== 'function' || typeof createRequestId !== 'function' || !coordination
    || typeof coordination.acquire !== 'function' || typeof coordination.release !== 'function') throw new Error('SMS preparation coordinator dependencies are required.');
  const active = new Set();
  function readActor() {
    try { return String(actorUid() || '').trim(); } catch { throw new Error('SMS coordinator actor unavailable.'); }
  }
  function requireActor(value) {
    if (readActor() !== value) throw new Error('SMS coordinator actor changed.');
  }
  async function acquire(value, options) {
    try { return exactCoordination(await coordination.acquire(value, options)); }
    catch (error) { if (error?.message === 'Another sender owns this SMS request.') throw error; throw new Error('SMS coordinator ownership unavailable.'); }
  }
  async function release(value) {
    try { await coordination.release(value); } catch { throw new Error('SMS coordinator ownership release unavailable.'); }
  }
  async function getRequest(intent, actor) {
    try { return exactRequest(await retryStore.getOrCreate(intent, () => { try { return String(createRequestId()); } catch { throw new Error('SMS coordinator identity unavailable.'); } }), actor); }
    catch (error) { if (error?.message === 'SMS coordinator identity unavailable.') throw error; throw new Error('SMS coordinator retry state unavailable.'); }
  }
  async function clearRequest(request) {
    try { await retryStore.clearCaptured(request); } catch { throw new Error('SMS coordinator retry clear unavailable.'); }
  }
  return Object.freeze({
    async prepare(intentInput, options = {}) {
      let intakeUrl; let signal;
      try {
        if (!options || typeof options !== 'object' || Array.isArray(options)
          || Object.keys(options).some(key => !['intakeUrl', 'signal'].includes(key))) deny();
        intakeUrl = options.intakeUrl;
        signal = Object.hasOwn(options, 'signal') ? options.signal : undefined;
      } catch { deny(); }
      const intent = exactIntent(intentInput);
      if (typeof intakeUrl !== 'string' || intakeUrl.length === 0 || intakeUrl.length > 2048) deny();
      const actor = readActor();
      if (!/^[A-Za-z0-9:_-]{1,128}$/.test(actor)) deny('A signed-in sender is required.');
      const ownershipBase = Object.freeze({ ownershipKey: `${actor}|${intent.feature}|${intent.intakeId}`, actorUid: actor, feature: intent.feature, intakeId: intent.intakeId });
      const activeKey = ownershipBase.ownershipKey;
      if (active.has(activeKey)) throw new Error('SMS request is already being prepared.');
      active.add(activeKey);
      let acquired = false;
      let releaseAttempted = false;
      let released = false;
      let request;
      let ownership = ownershipBase;
      const releaseOnce = async () => {
        if (releaseAttempted) return;
        releaseAttempted = true;
        await release(ownership);
        released = true;
      };
      try {
        const lease = await acquire(ownershipBase, signal === undefined ? undefined : { signal }); acquired = true;
        ownership = Object.freeze(Object.hasOwn(lease, 'leaseToken') ? { ...ownershipBase, leaseToken: lease.leaseToken } : ownershipBase);
        requireActor(actor);
        request = await getRequest(intent, actor); requireActor(actor);
        await Promise.resolve(); requireActor(actor);
        const client = Object.freeze({ feature: intent.feature, intakeId: intent.intakeId, intakeUrl, requestId: request.requestId });
        let outcome;
        try {
          const value = await prepare(client, Object.freeze({ uid: actor }));
          outcome = { kind: 'resolve', value };
        } catch (error) {
          outcome = { kind: 'reject', error };
        }
        requireActor(actor);
        let classified;
        try { classified = exactClassification(await classifyOutcome(Object.freeze(outcome))); }
        catch { throw new Error('SMS coordinator classification unavailable.'); }
        requireActor(actor);
        if (classified === 'ambiguous') return Object.freeze({ status: 'ambiguous', requestId: request.requestId });
        await releaseOnce(); requireActor(actor); await clearRequest(request);
        return Object.freeze({ status: classified === 'terminal-success' ? 'sent' : 'rejected', requestId: request.requestId });
      } finally {
        try { if (acquired && !releaseAttempted) await releaseOnce(); }
        finally { active.delete(activeKey); }
      }
    }
  });
}
