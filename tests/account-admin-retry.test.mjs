import test from 'node:test';
import assert from 'node:assert/strict';
import { createAccountAdminRetryStore, ACCOUNT_ADMIN_RETRY_TTL_MS } from '../assets/js/account-admin-retry.js';

function memoryStorage(fail = false) {
  const values = new Map();
  return {
    values,
    getItem: key => { if (fail) throw new Error('blocked'); return values.get(key) || null; },
    setItem: (key, value) => { if (fail) throw new Error('blocked'); values.set(key, value); },
    removeItem: key => { if (fail) throw new Error('blocked'); values.delete(key); }
  };
}

const digestHex = async value => `hash-${value.length}`;

test('durable retry reuses the exact key and clears it after success', async () => {
  const storage = memoryStorage();
  const now = 1000000;
  const first = createAccountAdminRetryStore({ storage, digestHex, actorUid: () => 'admin-1', now: () => now });
  const created = await first.getOrCreate('target|disable||reason', 'PAL_ACCOUNT', () => '1234567890123456');
  const reloaded = createAccountAdminRetryStore({ storage, digestHex, actorUid: () => 'admin-1', now: () => now + 10 });
  const resumed = await reloaded.getOrCreate('target|disable||reason', 'PAL_ACCOUNT', () => 'different123456');
  assert.equal(resumed.idempotencyKey, created.idempotencyKey);
  reloaded.clear('target|disable||reason', resumed.storageKey);
  assert.equal(storage.values.size, 0);
});

test('expired and future retry records are never reused', async () => {
  const request = 'target|disable|reason';
  for (const saved of [
    JSON.stringify({ idempotencyKey: 'PAL_ACCOUNT_OLD123', createdAt: 1000 - ACCOUNT_ADMIN_RETRY_TTL_MS - 1 }),
    JSON.stringify({ idempotencyKey: 'PAL_ACCOUNT_FUTURE', createdAt: 1001 })
  ]) {
    const storage = memoryStorage();
    storage.values.set(`pal.account-admin.retry.v1.admin-1.hash-${request.length}`, saved);
    const store = createAccountAdminRetryStore({ storage, digestHex, actorUid: () => 'admin-1', now: () => 1000 });
    const result = await store.getOrCreate(request, 'PAL_ACCOUNT', () => 'NEW123456789012');
    assert.equal(result.idempotencyKey, 'PAL_ACCOUNT_NEW123456789012');
  }
});

test('corrupt retry storage fails closed instead of creating a new key', async () => {
  const request = 'target|disable|reason';
  const storage = memoryStorage();
  storage.values.set(`pal.account-admin.retry.v1.admin-1.hash-${request.length}`, '{broken');
  const store = createAccountAdminRetryStore({ storage, digestHex, actorUid: () => 'admin-1', now: () => 1000 });
  await assert.rejects(store.getOrCreate(request, 'PAL_ACCOUNT', () => 'NEW123456789012'), /unavailable/);
});

test('storage failure stops before creating an operation identifier', async () => {
  let created = false;
  const store = createAccountAdminRetryStore({ storage: memoryStorage(true), digestHex,
    actorUid: () => 'admin-1', now: () => 1000 });
  await assert.rejects(store.getOrCreate('request', 'PAL_ROLE', () => { created = true; return '123456789012'; }), /unavailable/);
  assert.equal(created, false);
});
