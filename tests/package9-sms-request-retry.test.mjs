import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createSmsRequestRetryStore, SMS_REQUEST_RETRY_TTL_MS } from '../assets/js/sms-request-retry.js';

function storage(fail = false) { const values = new Map(); return {
  values, getItem: key => { if (fail) throw new Error('blocked'); return values.get(key) ?? null; },
  setItem: (key, value) => { if (fail) throw new Error('blocked'); values.set(key, value); },
  removeItem: key => { if (fail) throw new Error('blocked'); values.delete(key); }
}; }
const intent = { feature: 'orientation-only', intakeId: 'intake_123456' };
const digestHex = async value => createHash('sha256').update(value).digest('hex');

test('exact business intent reuses one request identity across reloads', async () => {
  const s = storage(), first = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const one = await first.getOrCreate(intent, () => '0123456789abcdef0123456789abcdef');
  const second = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1010 });
  const two = await second.getOrCreate({ ...intent }, () => 'fedcba9876543210fedcba9876543210');
  assert.equal(two.requestId, one.requestId); assert.equal((await second.observe(intent)).status, 'pending');
});
test('feature or intake changes never reuse the request identity', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const one = await store.getOrCreate(intent, () => '0123456789abcdef0123456789abcdef');
  const two = await store.getOrCreate({ feature: 'new-hire-intake', intakeId: intent.intakeId }, () => 'fedcba9876543210fedcba9876543210');
  assert.notEqual(two.requestId, one.requestId);
});
test('ambiguous retry state survives until explicit clear', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  await store.getOrCreate(intent, () => '0123456789abcdef0123456789abcdef');
  assert.ok(await store.observe(intent)); await store.clear(intent); assert.equal(await store.observe(intent), null);
});
test('expired state is cleared before a new request identity is created', async () => {
  const s = storage(), old = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const one = await old.getOrCreate(intent, () => '0123456789abcdef0123456789abcdef');
  const later = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 + SMS_REQUEST_RETRY_TTL_MS + 1 });
  const two = await later.getOrCreate(intent, () => 'fedcba9876543210fedcba9876543210'); assert.notEqual(two.requestId, one.requestId);
});
test('expired replacement captures one clock value for read and replacement', async () => {
  const s = storage(); let calls = 0; const created = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => { calls++; return 1000; } });
  await created.getOrCreate(intent, () => '0123456789abcdef0123456789abcdef'); calls = 0;
  const later = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => { calls++; return 1000 + SMS_REQUEST_RETRY_TTL_MS + 1; } });
  const replacement = await later.getOrCreate(intent, () => 'fedcba9876543210fedcba9876543210');
  assert.equal(calls, 1); assert.equal(replacement.createdAt, 1000 + SMS_REQUEST_RETRY_TTL_MS + 1);
});
test('corrupt storage fails closed without generating an ID', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const key = `pal.sms.request.v1.office-1.${await digestHex('office-1|orientation-only|intake_123456')}`; s.values.set(key, '{bad'); let generated = false;
  await assert.rejects(store.getOrCreate(intent, () => { generated = true; return '0123456789abcdef0123456789abcdef'; }), /unavailable/); assert.equal(generated, false);
});
test('malformed old storage is never removed or regenerated', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const key = `pal.sms.request.v1.office-1.${await digestHex('office-1|orientation-only|intake_123456')}`;
  const malformed = JSON.stringify({ requestId: 'bad', createdAt: 1000 - SMS_REQUEST_RETRY_TTL_MS - 1, status: 'pending' }); s.values.set(key, malformed);
  let generated = false;
  await assert.rejects(store.getOrCreate(intent, () => { generated = true; return '0123456789abcdef0123456789abcdef'; }), /unavailable/);
  assert.equal(generated, false); assert.equal(s.values.get(key), malformed);
});
test('negative stored time is rejected without removal or ID generation', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: () => 1000 });
  const key = `pal.sms.request.v1.office-1.${await digestHex('office-1|orientation-only|intake_123456')}`;
  const malformed = JSON.stringify({ requestId: '0123456789abcdef0123456789abcdef', createdAt: -1, status: 'pending' }); s.values.set(key, malformed); let generated = false;
  await assert.rejects(store.getOrCreate(intent, () => { generated = true; return 'fedcba9876543210fedcba9876543210'; }), /unavailable/);
  assert.equal(generated, false); assert.equal(s.values.get(key), malformed);
});
test('storage failure stops before identity generation', async () => {
  let generated = false; const store = createSmsRequestRetryStore({ storage: storage(true), digestHex, actorUid: () => 'office-1' });
  await assert.rejects(store.getOrCreate(intent, () => { generated = true; return '0123456789abcdef0123456789abcdef'; }), /unavailable/); assert.equal(generated, false);
});
test('actor changes across async hashing fail without cross-actor storage access', async () => {
  const s = storage(); let actor = 'office-1';
  const changingDigest = async value => { actor = 'office-2'; return createHash('sha256').update(value).digest('hex'); };
  const store = createSmsRequestRetryStore({ storage: s, digestHex: changingDigest, actorUid: () => actor, now: () => 1000 }); let generated = false;
  await assert.rejects(store.getOrCreate(intent, () => { generated = true; return '0123456789abcdef0123456789abcdef'; }), /changed/);
  assert.equal(generated, false); assert.equal(s.values.size, 0);
});
test('invalid or failing clocks deny before storage mutation or ID generation', async () => {
  for (const clock of [() => Number.NaN, () => 1.5, () => -1, () => { throw new Error('clock'); }]) {
    const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1', now: clock }); let generated = false;
    await assert.rejects(store.getOrCreate(intent, () => { generated = true; return '0123456789abcdef0123456789abcdef'; }));
    assert.equal(generated, false); assert.equal(s.values.size, 0);
  }
});
test('identity, actor and input schemas fail closed', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1' });
  for (const bad of [{ ...intent, extra: true }, { feature: 'bad', intakeId: intent.intakeId }, { feature: intent.feature, intakeId: 'short' }]) await assert.rejects(store.observe(bad));
  const badActor = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => '' }); await assert.rejects(badActor.observe(intent));
});
test('hash output and generated request IDs are exact and bounded', async () => {
  const s = storage(), store = createSmsRequestRetryStore({ storage: s, digestHex, actorUid: () => 'office-1' });
  await assert.rejects(store.getOrCreate(intent, () => 'not-a-request-id'));
  const badHash = createSmsRequestRetryStore({ storage: s, digestHex: async () => 'bad', actorUid: () => 'office-1' }); await assert.rejects(badHash.observe(intent));
});
