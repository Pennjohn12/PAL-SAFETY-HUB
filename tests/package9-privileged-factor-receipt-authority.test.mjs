import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorReceiptAuthority } =
  require('../functions/privileged-factor-receipt-authority');
const { createPrivilegedFactorOperationCoordinator } =
  require('../functions/privileged-factor-operation-coordinator');
const denied = error => error?.code === 'permission-denied'
  && error?.message === 'Privileged factor receipt authority denied.';
const operationId = 'a'.repeat(64);
const binding = Object.freeze({ operationId, requestFingerprint: operationId,
  subjectUid: 'admin-target', stage: 'after-add' });
const session = Object.freeze({ opaque: 'server-verified-session-handle' });

function harness(overrides = {}) {
  let current = overrides.current ?? 1000;
  let verificationCalls = 0;
  const key = overrides.key || Buffer.alloc(32, 7);
  const authority = createPrivilegedFactorReceiptAuthority({
    key,
    lifetimeSeconds: overrides.lifetimeSeconds ?? 120,
    now: () => current,
    randomBytes: overrides.randomBytes || (() => Buffer.alloc(16, 9)),
    subjectSessionVerifier: overrides.subjectSessionVerifier || {
      verify: async (value, expected) => {
        verificationCalls += 1;
        assert.equal(value, session);
        return expected;
      }
    }
  });
  return { authority, key, setCurrent: value => { current = value; }, calls: () => verificationCalls };
}

test('authority issues one exact short-lived operation subject and stage receipt', async () => {
  const candidate = harness();
  const receipt = await candidate.authority.issue({ ...binding, subjectSession: session });
  assert.deepEqual(Object.keys(receipt).sort(), [
    'expiresAt', 'issuedAt', 'nonce', 'operationId', 'requestFingerprint', 'stage', 'subjectUid'
  ]);
  assert.deepEqual({ ...receipt, nonce: undefined }, { ...binding, issuedAt: 1000, expiresAt: 1120, nonce: undefined });
  assert.match(receipt.nonce, /^[A-Za-z0-9_-]{65}$/);
  assert.equal(candidate.calls(), 1);
  assert.equal(await candidate.authority.verify(receipt, binding), true);
});

test('actual coordinator accepts the authority receipt only with fresh exact Auth inventory and stage CAS', async () => {
  const candidate = harness();
  const receipt = await candidate.authority.issue({ ...binding, subjectSession: session });
  const events = [];
  const beforeFactors = [{ uid: 'old-factor', factorId: 'totp' }];
  const afterAddFactors = [{ uid: 'new-factor', factorId: 'totp' }, ...beforeFactors];
  const coordinator = createPrivilegedFactorOperationCoordinator({
    adapter: {
      prepare: async () => ({ kind: 'ordinary', status: 'pending', action: 'replace',
        subjectUid: binding.subjectUid, operationId, requestFingerprint: operationId,
        attemptClaim: { operationId, version: 1, expectedAttempts: 0, nextAttempt: 1 },
        stage: 'awaiting-add', stageClaim: { operationId, version: 1,
          expectedStage: 'awaiting-add', nextStage: 'after-add-confirmed' },
        beforeFactors, afterAddFactors, finalFactors: [{ uid: 'new-factor', factorId: 'totp' }] }),
      claimAttempt: async () => { events.push('claim'); return true; },
      confirmStage: async () => { events.push('stage-cas'); return true; },
      complete: async () => { events.push('complete'); return true; }
    },
    authApi: {
      getUser: async () => { events.push('auth-read'); return { multiFactor: { enrolledFactors: afterAddFactors } }; },
      revokeRefreshTokens: async () => { events.push('revoke'); }
    },
    receiptVerifier: candidate.authority,
    now: () => 1000
  });
  assert.deepEqual(await coordinator.execute({ request: {}, receipts: [receipt] }),
    { status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
  assert.deepEqual(events, ['claim', 'auth-read', 'stage-cas']);
});

test('issuer requires an exact server-verified subject-session projection', async () => {
  for (const projected of [false, null, {}, { ...binding, subjectUid: 'other' },
    { ...binding, extra: true }]) {
    const candidate = harness({ subjectSessionVerifier: { verify: async () => projected } });
    await assert.rejects(candidate.authority.issue({ ...binding, subjectSession: session }), denied);
  }
  const rejected = harness({ subjectSessionVerifier: { verify: async () => { throw new Error('private'); } } });
  await assert.rejects(rejected.authority.issue({ ...binding, subjectSession: session }), denied);
});

test('client cannot choose timestamps nonce stage subject fingerprint or extra fields', async () => {
  const candidate = harness();
  for (const input of [
    { ...binding },
    { ...binding, subjectSession: session, issuedAt: 1 },
    { ...binding, subjectSession: session, operationId: 'b'.repeat(64) },
    { ...binding, subjectSession: session, requestFingerprint: 'b'.repeat(64) },
    { ...binding, subjectSession: session, subjectUid: '../admin' },
    { ...binding, subjectSession: session, stage: 'complete' }
  ]) await assert.rejects(candidate.authority.issue(input), denied);
  assert.equal(candidate.calls(), 0);
});

test('verification rejects every signed field mutation wrong key and time boundary', async () => {
  const source = harness();
  const receipt = await source.authority.issue({ ...binding, subjectSession: session });
  const mutations = [
    { ...receipt, operationId: 'b'.repeat(64) },
    { ...receipt, requestFingerprint: 'b'.repeat(64) },
    { ...receipt, subjectUid: 'other' },
    { ...receipt, stage: 'after-remove' },
    { ...receipt, issuedAt: 999 },
    { ...receipt, expiresAt: 1121 },
    { ...receipt, nonce: `${receipt.nonce.slice(0, -1)}${receipt.nonce.endsWith('A') ? 'B' : 'A'}` },
    { ...receipt, extra: true }
  ];
  for (const value of mutations) await assert.rejects(source.authority.verify(value, binding), denied);
  await assert.rejects(harness({ key: Buffer.alloc(32, 8) }).authority.verify(receipt, binding), denied);
  source.setCurrent(999);
  await assert.rejects(source.authority.verify(receipt, binding), denied);
  source.setCurrent(1121);
  await assert.rejects(source.authority.verify(receipt, binding), denied);
  source.setCurrent(1120);
  assert.equal(await source.authority.verify(receipt, binding), true);
});

test('constructor time entropy and key inputs fail closed and caller key mutation is isolated', async () => {
  for (const candidate of [
    {}, { key: Buffer.alloc(31), subjectSessionVerifier: { verify: async () => binding } },
    { key: Buffer.alloc(32), subjectSessionVerifier: {}, lifetimeSeconds: 120 },
    { key: Buffer.alloc(32), subjectSessionVerifier: { verify: async () => binding }, lifetimeSeconds: 29 },
    { key: Buffer.alloc(32), subjectSessionVerifier: { verify: async () => binding }, lifetimeSeconds: 301 }
  ]) assert.throws(() => createPrivilegedFactorReceiptAuthority(candidate), denied);
  await assert.rejects(harness({ current: -1 }).authority.issue({ ...binding, subjectSession: session }), denied);
  await assert.rejects(harness({ randomBytes: () => Buffer.alloc(15) }).authority.issue({ ...binding, subjectSession: session }), denied);
  const candidate = harness();
  const receipt = await candidate.authority.issue({ ...binding, subjectSession: session });
  candidate.key.fill(0);
  assert.equal(await candidate.authority.verify(receipt, binding), true);
});

test('authority source is local unwired and contains no persistence export token or provider secret', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-receipt-authority.js', import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.doesNotMatch(index, /privileged-factor-receipt-authority|createPrivilegedFactorReceiptAuthority/);
  assert.doesNotMatch(source, /firebase-admin|firestore|secretmanager|process\.env|module\.exports\s*=\s*\{[^}]*key/i);
  assert.match(source, /timingSafeEqual/);
  assert.match(source, /PAL_PRIVILEGED_FACTOR_RECEIPT_V1/);
});
