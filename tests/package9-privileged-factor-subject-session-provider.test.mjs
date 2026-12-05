import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorSubjectSessionProvider } =
  require('../functions/privileged-factor-subject-session-provider');
const { createPrivilegedFactorReceiptAuthority } = require('../functions/privileged-factor-receipt-authority');
const operationId = 'c'.repeat(64);
const binding = Object.freeze({ operationId, requestFingerprint: operationId,
  subjectUid: 'admin-target', stage: 'after-add' });
const oldFactor = Object.freeze({ uid: 'old-factor', factorId: 'totp' });
const newFactor = Object.freeze({ uid: 'new-factor', factorId: 'totp' });
const operation = (overrides = {}) => ({ operationId, requestFingerprint: operationId,
  subjectUid: 'admin-target', subjectRole: 'admin', action: 'replace', status: 'pending',
  stage: 'awaiting-add', oldFactorUid: oldFactor.uid, beforeFactors: [oldFactor],
  afterAddFactors: [newFactor, oldFactor], finalFactors: [newFactor], expiresAt: 1900, ...overrides });
const evidence = (overrides = {}) => ({ uid: 'admin-target', email: 'admin@example.com', role: 'admin',
  factorType: 'totp', factorUid: oldFactor.uid, authTime: 950, ageSeconds: 50, ...overrides });
const denied = error => error?.code === 'permission-denied'
  && error?.message === 'Privileged factor subject session denied.';

function harness({ auth = evidence(), stored = operation(), current = 1000 } = {}) {
  const calls = [];
  const provider = createPrivilegedFactorSubjectSessionProvider({
    authPolicy: { requireFreshMfa: async request => { calls.push(['auth', request]); return auth; } },
    readOperation: async id => { calls.push(['operation', id]); return stored; },
    now: () => current
  });
  return { provider, calls };
}

test('provider binds fresh current subject MFA to one exact pending add stage', async () => {
  const candidate = harness();
  const session = Object.freeze({ request: 'opaque' });
  assert.deepEqual(await candidate.provider.verify(session, binding), binding);
  assert.deepEqual(candidate.calls, [['auth', session], ['operation', operationId]]);
});

test('provider authorizes only the action-compatible current operation stage', async () => {
  const rows = [
    [binding, operation()],
    [{ ...binding, stage: 'after-remove' }, operation({ stage: 'after-add-confirmed' })],
    [{ ...binding, stage: 'after-remove' }, operation({ action: 'remove', stage: 'awaiting-remove',
      beforeFactors: [newFactor, oldFactor], afterAddFactors: null, finalFactors: [newFactor] })]
  ];
  for (const [expected, stored] of rows) assert.deepEqual(await harness({ stored }).provider.verify({}, expected), expected);
  for (const [expected, stored] of [
    [binding, operation({ stage: 'after-add-confirmed' })],
    [{ ...binding, stage: 'after-remove' }, operation({ stage: 'awaiting-add' })],
    [binding, operation({ action: 'remove', stage: 'awaiting-remove', afterAddFactors: null })]
  ]) await assert.rejects(harness({ stored }).provider.verify({}, expected), denied);
});

test('authority issues only after the concrete provider validates session and named operation', async () => {
  const candidate = harness();
  const authority = createPrivilegedFactorReceiptAuthority({ key: Buffer.alloc(32, 3),
    subjectSessionVerifier: candidate.provider, now: () => 1000, randomBytes: () => Buffer.alloc(16, 4) });
  const receipt = await authority.issue({ ...binding, subjectSession: { request: 'opaque' } });
  assert.equal(await authority.verify(receipt, binding), true);
  assert.equal(candidate.calls.length, 2);
});

test('identity role factor freshness expiry and operation binding drift all fail closed', async () => {
  const cases = [
    { auth: evidence({ uid: 'other' }) }, { auth: evidence({ role: 'office' }) },
    { auth: evidence({ factorUid: 'other-factor' }) }, { auth: evidence({ factorType: 'phone' }) },
    { auth: evidence({ ageSeconds: 301 }) }, { auth: evidence({ extra: true }) },
    { stored: operation({ subjectUid: 'other' }) }, { stored: operation({ requestFingerprint: 'd'.repeat(64) }) },
    { stored: operation({ subjectRole: 'office' }) }, { stored: operation({ status: 'complete' }) },
    { stored: operation({ expiresAt: 999 }) }, { current: 1901 },
    { stored: operation({ oldFactorUid: 'missing-factor' }) },
    { stored: operation({ afterAddFactors: [{ uid: 'other-factor', factorId: 'totp' }, oldFactor] }) },
    { stored: operation({ finalFactors: [oldFactor] }) },
    { stored: operation({ action: 'remove', stage: 'awaiting-remove', afterAddFactors: null,
      beforeFactors: [oldFactor], finalFactors: [oldFactor] }) }
  ];
  for (const value of cases) await assert.rejects(harness(value).provider.verify({}, binding), denied);
});

test('malformed provider dependencies evidence operations and private errors are fixed denials', async () => {
  for (const value of [{}, { authPolicy: {}, readOperation: async () => operation() },
    { authPolicy: { requireFreshMfa: async () => evidence() } }]) {
    assert.throws(() => createPrivilegedFactorSubjectSessionProvider(value), denied);
  }
  for (const candidate of [
    createPrivilegedFactorSubjectSessionProvider({ authPolicy: { requireFreshMfa: async () => { throw new Error('token'); } }, readOperation: async () => operation() }),
    createPrivilegedFactorSubjectSessionProvider({ authPolicy: { requireFreshMfa: async () => evidence() }, readOperation: async () => { throw new Error('db'); } })
  ]) await assert.rejects(candidate.verify({}, binding), denied);
  await assert.rejects(harness().provider.verify({}, { ...binding, extra: true }), denied);
});

test('provider is unwired and contains no query list mutation secret or session persistence', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-subject-session-provider.js', import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.doesNotMatch(index, /privileged-factor-subject-session-provider|createPrivilegedFactorSubjectSessionProvider/);
  assert.doesNotMatch(source, /\.where\(|\.list|\.getUsers|\.set\(|\.update\(|secretmanager|process\.env|firebase-admin/i);
  assert.match(source, /readOperation\(binding\.operationId\)/);
  assert.match(source, /requireFreshMfa/);
});
