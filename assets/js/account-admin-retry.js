export const ACCOUNT_ADMIN_RETRY_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function createAccountAdminRetryStore({ storage, digestHex, actorUid, now = () => Date.now() } = {}) {
  if (!storage || typeof digestHex !== 'function' || typeof actorUid !== 'function') {
    throw new Error('Durable account recovery dependencies are required.');
  }
  const memory = new Map();

  async function storageKey(requestKey) {
    const uid = String(actorUid() || '').trim();
    if (!uid) throw new Error('A signed-in Admin is required for account recovery.');
    return `pal.account-admin.retry.v1.${uid}.${await digestHex(String(requestKey || ''))}`;
  }

  async function getOrCreate(requestKey, prefix, createId) {
    const key = await storageKey(requestKey);
    if (memory.has(requestKey)) return { idempotencyKey: memory.get(requestKey), storageKey: key };
    let saved;
    try {
      saved = JSON.parse(storage.getItem(key) || 'null');
    } catch (error) {
      throw new Error('Durable account recovery storage is unavailable.');
    }
    const current = Number(now());
    if (saved && /^[A-Za-z0-9_-]{12,120}$/.test(saved.idempotencyKey)
      && Number.isFinite(saved.createdAt) && saved.createdAt <= current
      && current - saved.createdAt <= ACCOUNT_ADMIN_RETRY_TTL_MS) {
      memory.set(requestKey, saved.idempotencyKey);
      return { idempotencyKey: saved.idempotencyKey, storageKey: key };
    }
    const idempotencyKey = `${prefix}_${createId()}`;
    if (!/^[A-Za-z0-9_-]{12,120}$/.test(idempotencyKey)) throw new Error('Invalid account recovery identifier.');
    try {
      storage.setItem(key, JSON.stringify({ idempotencyKey, createdAt: current }));
    } catch (error) {
      throw new Error('Durable account recovery storage is unavailable.');
    }
    memory.set(requestKey, idempotencyKey);
    return { idempotencyKey, storageKey: key };
  }

  function clear(requestKey, storageKey) {
    storage.removeItem(storageKey);
    memory.delete(requestKey);
  }

  return { clear, getOrCreate };
}
