const FEATURES = new Set(['new-hire-intake', 'orientation-only']);
export const SMS_REQUEST_RETRY_TTL_MS = 24 * 60 * 60 * 1000;

function deny(message = 'SMS request identity is invalid.') { throw new Error(message); }
function exactIntent(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).sort().join('|') !== 'feature|intakeId') deny();
  if (typeof value.feature !== 'string' || !FEATURES.has(value.feature)
    || typeof value.intakeId !== 'string' || !/^[A-Za-z0-9_-]{8,180}$/.test(value.intakeId)) deny();
  return Object.freeze({ feature: value.feature, intakeId: value.intakeId });
}
function parseRecord(value, now) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== 'createdAt|requestId|status'
    || typeof value.requestId !== 'string' || !/^[0-9a-f]{32}$/.test(value.requestId)
    || value.status !== 'pending' || !Number.isSafeInteger(value.createdAt) || value.createdAt < 0) {
    throw new Error('SMS request retry storage is unavailable.');
  }
  if (value.createdAt > now) throw new Error('SMS request retry storage is unavailable.');
  if (now - value.createdAt > SMS_REQUEST_RETRY_TTL_MS) return { expired: true, record: null };
  return { expired: false, record: Object.freeze({ requestId: value.requestId, createdAt: value.createdAt, status: value.status }) };
}

export function createSmsRequestRetryStore({ storage, digestHex, actorUid, now = () => Date.now() } = {}) {
  if (!storage || typeof storage.getItem !== 'function' || typeof storage.setItem !== 'function'
    || typeof storage.removeItem !== 'function' || typeof digestHex !== 'function' || typeof actorUid !== 'function') {
    throw new Error('SMS request retry dependencies are required.');
  }
  const memory = new Map();
  function currentTime() {
    const value = Number(now());
    if (!Number.isSafeInteger(value) || value < 0) throw new Error('SMS request retry time is unavailable.');
    return value;
  }
  async function createBinding(intent) {
    const value = exactIntent(intent);
    const firstUid = String(actorUid() || '').trim();
    if (!/^[A-Za-z0-9:_-]{1,128}$/.test(firstUid)) deny('A signed-in sender is required.');
    const digest = await digestHex(`${firstUid}|${value.feature}|${value.intakeId}`);
    if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) deny('Request identity hashing failed.');
    const secondUid = String(actorUid() || '').trim();
    if (secondUid !== firstUid) deny('Sender identity changed during request preparation.');
    return Object.freeze({ intent: value, actorUid: firstUid, storageKey: `pal.sms.request.v1.${firstUid}.${digest}` });
  }
  function readBinding(binding, operationNow) {
    const { storageKey } = binding;
    let raw;
    try { raw = storage.getItem(storageKey); } catch { throw new Error('SMS request retry storage is unavailable.'); }
    if (raw === null) return null;
    let parsed;
    try { parsed = JSON.parse(raw); } catch { throw new Error('SMS request retry storage is unavailable.'); }
    const parsedRecord = parseRecord(parsed, operationNow);
    if (parsedRecord.expired) {
      try { storage.removeItem(storageKey); } catch { throw new Error('SMS request retry storage is unavailable.'); }
      memory.delete(storageKey);
      return null;
    }
    const record = parsedRecord.record;
    memory.set(storageKey, record);
    return Object.freeze({ ...record, storageKey });
  }
  async function getOrCreate(intent, createId) {
    if (typeof createId !== 'function') deny('Request identity generator is required.');
    const binding = await createBinding(intent);
    const operationNow = currentTime();
    const existing = readBinding(binding, operationNow);
    if (existing) return existing;
    const requestId = String(createId());
    if (!/^[0-9a-f]{32}$/.test(requestId)) deny('Request identity generator returned an invalid ID.');
    const record = Object.freeze({ requestId, createdAt: operationNow, status: 'pending' });
    try { storage.setItem(binding.storageKey, JSON.stringify(record)); } catch { throw new Error('SMS request retry storage is unavailable.'); }
    memory.set(binding.storageKey, record);
    return Object.freeze({ ...record, storageKey: binding.storageKey });
  }
  async function observe(intent) {
    const binding = await createBinding(intent);
    return readBinding(binding, currentTime());
  }
  async function clear(intent) {
    const { storageKey } = await createBinding(intent);
    try { storage.removeItem(storageKey); } catch { throw new Error('SMS request retry storage is unavailable.'); }
    memory.delete(storageKey);
  }
  function clearCaptured(value) {
    if (!value || typeof value !== 'object' || Object.keys(value).sort().join('|') !== 'createdAt|requestId|status|storageKey'
      || !/^[0-9a-f]{32}$/.test(value.requestId) || value.status !== 'pending' || !Number.isSafeInteger(value.createdAt) || value.createdAt < 0
      || typeof value.storageKey !== 'string' || !/^pal\.sms\.request\.v1\.[A-Za-z0-9:_-]{1,128}\.[0-9a-f]{64}$/.test(value.storageKey)) {
      throw new Error('SMS request retry binding is unavailable.');
    }
    try { storage.removeItem(value.storageKey); } catch { throw new Error('SMS request retry storage is unavailable.'); }
    memory.delete(value.storageKey);
  }
  return Object.freeze({ clear, clearCaptured, getOrCreate, observe });
}
