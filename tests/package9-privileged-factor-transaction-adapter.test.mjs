import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorOperationCoordinator } =
  require('../functions/privileged-factor-operation-coordinator.js');
const { createPrivilegedFactorTransactionAdapter, SCHEMA_VERSION } =
  require('../functions/privileged-factor-transaction-adapter.js');
const { derivePrivilegedFactorOperationId } =
  require('../functions/privileged-factor-recovery-policy.js');

const now = 2_000_000_000;
const oldFactor = { uid: 'old-factor', factorId: 'totp' };
const newFactor = { uid: 'new-factor', factorId: 'totp' };
const before = [oldFactor];
const afterAdd = [newFactor, oldFactor];
const final = [newFactor];
const clone = value => value === undefined ? undefined : structuredClone(value);

class FakeDb {
  constructor(seed = {}) {
    this.rows = new Map(Object.entries(seed).map(([key, value]) => [key, clone(value)]));
    this.queue = Promise.resolve();
    this.throwAfterNextCommit = false;
    this.transactionCalls = 0;
  }
  collection(name) {
    return { doc: id => ({ path: `${name}/${id}` }) };
  }
  async runTransaction(callback) {
    this.transactionCalls += 1;
    const run = this.queue.then(async () => {
      const working = new Map([...this.rows].map(([key, value]) => [key, clone(value)]));
      const transaction = {
        get: async ref => ({ exists: working.has(ref.path), data: () => clone(working.get(ref.path)) }),
        create: (ref, value) => {
          if (working.has(ref.path)) throw new Error('collision');
          working.set(ref.path, clone(value));
        },
        update: (ref, value) => {
          if (!working.has(ref.path)) throw new Error('missing');
          working.set(ref.path, { ...working.get(ref.path), ...clone(value) });
        }
      };
      const result = await callback(transaction);
      this.rows = working;
      if (this.throwAfterNextCommit) {
        this.throwAfterNextCommit = false;
        throw new Error('ambiguous commit');
      }
      return result;
    });
    this.queue = run.catch(() => {});
    return run;
  }
}

function authUser(uid, enrolledFactors = before, overrides = {}) {
  return { uid, disabled: false, emailVerified: true,
    tokensValidAfterTime: new Date((now - 3600) * 1000).toISOString(),
    multiFactor: { enrolledFactors: clone(enrolledFactors) }, ...overrides };
}
function profile(uid, role = 'admin') {
  return { uid, role, accessLevel: role, accountState: 'active', disabled: false };
}
function operation(action = 'replace', subjectUid = 'admin-target', factors = before, overrides = {}) {
  const draft = { idempotencyKey: 'PAL_FACTOR_CHANGE_1234', oldFactorUid: 'old-factor',
    newFactor, ...overrides };
  return {
    operationId: derivePrivilegedFactorOperationId({ subjectUid, subjectRole: 'admin',
      subjectAccessLevel: 'admin', action, oldFactorUid: draft.oldFactorUid,
      newFactor: draft.newFactor, beforeFactors: factors, idempotencyKey: draft.idempotencyKey }),
    ...draft
  };
}
function input(operationValue = operation(), sessionFactor = oldFactor, overrides = {}) {
  return { request: { action: 'replace', subjectUid: 'admin-target',
    actorSession: { uid: 'admin-target', authTime: now - 60,
      factorUid: sessionFactor.uid, factorId: sessionFactor.factorId },
    approvalUids: [], operation: operationValue, ...overrides }, receipts: [] };
}
function receipt(operationValue, stage) {
  return { operationId: operationValue.operationId, requestFingerprint: operationValue.operationId,
    subjectUid: 'admin-target', stage, issuedAt: now - 10, expiresAt: now + 100,
    nonce: `abcdefghijklmnopqrstuv-${stage}` };
}
function setup() {
  const db = new FakeDb({ 'users/admin-target': profile('admin-target') });
  const authUsers = new Map([['admin-target', authUser('admin-target')]]);
  const calls = { auth: 0, revoke: 0 };
  const authApi = {
    getUser: async uid => { calls.auth += 1; return clone(authUsers.get(uid)); },
    revokeRefreshTokens: async () => { calls.revoke += 1; }
  };
  const adapter = createPrivilegedFactorTransactionAdapter({ db, authApi, now: () => now });
  const coordinator = createPrivilegedFactorOperationCoordinator({
    adapter, authApi, now: () => now,
    receiptVerifier: { verify: async () => { calls.verify = (calls.verify || 0) + 1; return true; } }
  });
  return { db, authUsers, adapter, coordinator, calls };
}
async function advanceToFinalConfirmed(environment) {
  const { adapter, authUsers } = environment;
  const op = operation();
  const addInput = input(op);
  const addContext = await adapter.prepare(addInput);
  assert.equal(await adapter.claimAttempt(addContext, addContext.attemptClaim), true);
  authUsers.set('admin-target', authUser('admin-target', afterAdd));
  assert.equal(await adapter.confirmStage(addContext, addContext.stageClaim, 'after-add', afterAdd), true);
  authUsers.set('admin-target', authUser('admin-target', final));
  const removeContext = await adapter.prepare(input(op, newFactor));
  assert.equal(await adapter.claimAttempt(removeContext, removeContext.attemptClaim), true);
  assert.equal(await adapter.confirmStage(
    removeContext, removeContext.stageClaim, 'after-remove', final), true);
  return { op, context: removeContext };
}
function setupRecovery() {
  const db = new FakeDb({
    'users/admin-target': profile('admin-target'),
    'users/admin-1': profile('admin-1'),
    'users/admin-2': profile('admin-2')
  });
  const recoveryOperation = operation('lost-factor-recovery');
  for (const adminUid of ['admin-1', 'admin-2']) {
    db.rows.set(`privilegedFactorApprovals/${recoveryOperation.operationId}_${adminUid}`, {
      operationId: recoveryOperation.operationId, requestFingerprint: recoveryOperation.operationId,
      subjectUid: 'admin-target', action: 'lost-factor-recovery', adminUid,
      approvedAt: now - 30, authTime: now - 60,
      factorUid: `${adminUid}-factor`, factorId: 'totp'
    });
  }
  const authUsers = new Map([
    ['admin-target', authUser('admin-target')],
    ['admin-1', authUser('admin-1', [{ uid: 'admin-1-factor', factorId: 'totp' }])],
    ['admin-2', authUser('admin-2', [{ uid: 'admin-2-factor', factorId: 'totp' }])]
  ]);
  const calls = { auth: 0, revoke: 0 };
  const authApi = {
    getUser: async uid => { calls.auth += 1; return clone(authUsers.get(uid)); },
    revokeRefreshTokens: async () => { calls.revoke += 1; }
  };
  const adapter = createPrivilegedFactorTransactionAdapter({ db, authApi, now: () => now });
  const coordinator = createPrivilegedFactorOperationCoordinator({
    adapter, authApi, now: () => now,
    receiptVerifier: { verify: async () => { calls.verify = (calls.verify || 0) + 1; return true; } }
  });
  const candidate = { request: { action: 'lost-factor-recovery', subjectUid: 'admin-target',
    actorSession: null, approvalUids: ['admin-1', 'admin-2'], operation: recoveryOperation }, receipts: [] };
  return { db, authUsers, adapter, coordinator, recoveryOperation, candidate, calls };
}
const denied = error => {
  assert.equal(error.code, 'permission-denied');
  return true;
};

test('actual adapter and coordinator persist replacement across separate invocations', async () => {
  const { db, authUsers, adapter, coordinator } = setup();
  const op = operation();
  const addInput = input(op);
  const prepared = await adapter.prepare(addInput);
  assert.equal(prepared.stage, 'awaiting-add');
  assert.equal(db.rows.get(`privilegedFactorOperations/${op.operationId}`).claimedAttempts, 0);

  authUsers.set('admin-target', authUser('admin-target', afterAdd));
  addInput.receipts = [receipt(op, 'after-add')];
  assert.deepEqual(await coordinator.execute(addInput),
    { status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
  let stored = db.rows.get(`privilegedFactorOperations/${op.operationId}`);
  assert.equal(stored.stage, 'after-add-confirmed');
  assert.equal(stored.claimedAttempts, 1);

  authUsers.set('admin-target', authUser('admin-target', final));
  const removeInput = input(op, newFactor);
  removeInput.receipts = [receipt(op, 'after-remove')];
  assert.deepEqual(await coordinator.execute(removeInput), { status: 'complete', duplicate: false });
  stored = db.rows.get(`privilegedFactorOperations/${op.operationId}`);
  assert.equal(stored.stage, 'complete');
  assert.equal(stored.operation.status, 'complete');
  assert.equal(stored.claimedAttempts, 2);
  assert.equal(db.rows.get('users/admin-target').factorOperationLock, null);
  assert.deepEqual(db.rows.get(`privilegedFactorCompletionAudit/${op.operationId}`).finalFactors, final);

  const replay = input(op, newFactor);
  assert.deepEqual(await coordinator.execute(replay), { status: 'complete', duplicate: true });
});

test('preparation retry preserves the unclaimed initial attempt', async () => {
  const { adapter } = setup();
  const candidate = input();
  const first = await adapter.prepare(candidate);
  const second = await adapter.prepare(candidate);
  assert.deepEqual(first.attemptClaim, second.attemptClaim);
  assert.deepEqual(second.attemptClaim, {
    operationId: candidate.request.operation.operationId,
    version: 1, expectedAttempts: 0, nextAttempt: 1
  });
});

test('attempt CAS has one winner and an exact confirmed stage is idempotent', async () => {
  const { adapter, authUsers } = setup();
  const op = operation();
  const candidate = input(op);
  const context = await adapter.prepare(candidate);
  assert.equal(await adapter.claimAttempt(context, context.attemptClaim), true);
  assert.equal(await adapter.claimAttempt(context, context.attemptClaim), false);
  authUsers.set('admin-target', authUser('admin-target', afterAdd));
  assert.equal(await adapter.confirmStage(context, context.stageClaim, 'after-add', afterAdd), true);
  assert.equal(await adapter.confirmStage(context, context.stageClaim, 'after-add', afterAdd), true);
  assert.equal(await adapter.confirmStage(context, context.stageClaim, 'after-add', before), false);
});

test('ambiguous committed stage confirmation replays without another attempt', async () => {
  const environment = setup();
  const op = operation();
  const candidate = input(op);
  await environment.adapter.prepare(candidate);
  environment.authUsers.set('admin-target', authUser('admin-target', afterAdd));
  candidate.receipts = [receipt(op, 'after-add')];
  const context = await environment.adapter.prepare(candidate);
  assert.equal(await environment.adapter.claimAttempt(context, context.attemptClaim), true);
  environment.db.throwAfterNextCommit = true;
  await assert.rejects(environment.adapter.confirmStage(
    context, context.stageClaim, 'after-add', afterAdd), /ambiguous commit/);
  assert.equal(environment.db.rows.get(
    `privilegedFactorOperations/${op.operationId}`).stage, 'after-add-confirmed');
  assert.deepEqual(await environment.coordinator.execute(candidate),
    { status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
  assert.equal(environment.db.rows.get(
    `privilegedFactorOperations/${op.operationId}`).claimedAttempts, 1);
});

test('collisions and transaction-fresh profile drift fail closed without partial state', async () => {
  const collision = setup();
  const op = operation();
  collision.db.rows.set(`privilegedFactorPrepareAudit/${op.operationId}`, { corrupt: true });
  await assert.rejects(collision.adapter.prepare(input(op)), denied);
  assert.equal(collision.db.rows.has(`privilegedFactorOperations/${op.operationId}`), false);
  assert.equal(collision.db.rows.get('users/admin-target').factorOperationLock, undefined);

  const drift = setup();
  drift.db.rows.set('users/admin-target', { ...profile('admin-target'), role: 'employee', accessLevel: 'employee' });
  await assert.rejects(drift.adapter.prepare(input()), denied);
  assert.equal([...drift.db.rows.keys()].some(key => key.startsWith('privilegedFactorOperations/')), false);
});

test('malformed receipt envelopes stop before Auth reads transactions or writes', async () => {
  for (const receipts of [null, {}, [receipt(operation(), 'after-add'), receipt(operation(), 'after-remove')]]) {
    const environment = setup();
    const candidate = input();
    candidate.receipts = receipts;
    const beforeRows = clone(Object.fromEntries(environment.db.rows));
    await assert.rejects(environment.coordinator.execute(candidate), denied);
    assert.equal(environment.calls.auth, 0);
    assert.equal(environment.db.transactionCalls, 0);
    assert.deepEqual(Object.fromEntries(environment.db.rows), beforeRows);
  }
  const recovery = setupRecovery();
  recovery.candidate.receipts = [receipt(recovery.recoveryOperation, 'after-add')];
  const beforeRows = clone(Object.fromEntries(recovery.db.rows));
  await assert.rejects(recovery.coordinator.execute(recovery.candidate), denied);
  assert.equal(recovery.calls.auth, 0);
  assert.equal(recovery.db.transactionCalls, 0);
  assert.deepEqual(Object.fromEntries(recovery.db.rows), beforeRows);
  assert.equal(recovery.db.rows.get('users/admin-target').disabled, false);
});

test('every malformed single receipt field stops at the shared pure preflight', async () => {
  const op = operation();
  const valid = receipt(op, 'after-add');
  const { nonce: _removed, ...missing } = valid;
  const malformed = [
    missing,
    { ...valid, extra: true },
    { ...valid, operationId: 'e'.repeat(64) },
    { ...valid, requestFingerprint: 'e'.repeat(64) },
    { ...valid, subjectUid: 'other-admin' },
    { ...valid, stage: 'unknown' },
    { ...valid, issuedAt: '1' },
    { ...valid, expiresAt: valid.issuedAt },
    { ...valid, expiresAt: valid.issuedAt + 301 },
    { ...valid, nonce: 'short' }
  ];
  for (const badReceipt of malformed) {
    const environment = setup();
    const candidate = input(op);
    candidate.receipts = [badReceipt];
    const beforeRows = clone(Object.fromEntries(environment.db.rows));
    await assert.rejects(environment.coordinator.execute(candidate), denied);
    assert.equal(environment.calls.auth, 0);
    assert.equal(environment.calls.verify || 0, 0);
    assert.equal(environment.calls.revoke, 0);
    assert.equal(environment.db.transactionCalls, 0);
    assert.deepEqual(Object.fromEntries(environment.db.rows), beforeRows);
  }
});

test('pending operation completion-audit collision denies without attempt consumption', async () => {
  const environment = setup();
  const op = operation();
  await environment.adapter.prepare(input(op));
  const operationKey = `privilegedFactorOperations/${op.operationId}`;
  environment.db.rows.set(`privilegedFactorCompletionAudit/${op.operationId}`, { corrupt: true });
  const beforeRows = clone(Object.fromEntries(environment.db.rows));
  await assert.rejects(environment.adapter.prepare(input(op)), denied);
  assert.deepEqual(Object.fromEntries(environment.db.rows), beforeRows);
  assert.equal(environment.db.rows.get(operationKey).claimedAttempts, 0);
});

test('every CAS rejects corrupted immutable audit and current profile drift', async () => {
  const corrupt = setup();
  const op = operation();
  const context = await corrupt.adapter.prepare(input(op));
  corrupt.db.rows.set(`privilegedFactorPrepareAudit/${op.operationId}`, { corrupt: true });
  await assert.rejects(corrupt.adapter.claimAttempt(context, context.attemptClaim), denied);
  assert.equal(corrupt.db.rows.get(`privilegedFactorOperations/${op.operationId}`).claimedAttempts, 0);

  const drift = setup();
  const ready = await advanceToFinalConfirmed(drift);
  drift.db.rows.set('users/admin-target',
    { ...drift.db.rows.get('users/admin-target'), role: 'office', accessLevel: 'office' });
  assert.equal(await drift.adapter.complete(ready.context, final), false);
  assert.equal(drift.db.rows.get(`privilegedFactorOperations/${ready.op.operationId}`).operation.status, 'pending');
  assert.equal(drift.db.rows.has(`privilegedFactorCompletionAudit/${ready.op.operationId}`), false);
});

test('claim and stage CAS reject every transaction-fresh profile authority drift', async () => {
  const changes = [
    value => ({ ...value, uid: 'other-admin' }),
    value => ({ ...value, role: 'office' }),
    value => ({ ...value, accessLevel: 'office' }),
    value => ({ ...value, accountState: 'factor-recovery-pending' }),
    value => ({ ...value, disabled: true }),
    value => ({ ...value, factorOperationLock: { ...value.factorOperationLock, extra: true } })
  ];
  for (const change of changes) {
    const claimEnvironment = setup();
    const claimContext = await claimEnvironment.adapter.prepare(input());
    claimEnvironment.db.rows.set('users/admin-target',
      change(claimEnvironment.db.rows.get('users/admin-target')));
    assert.equal(await claimEnvironment.adapter.claimAttempt(
      claimContext, claimContext.attemptClaim), false);

    const stageEnvironment = setup();
    const stageContext = await stageEnvironment.adapter.prepare(input());
    assert.equal(await stageEnvironment.adapter.claimAttempt(
      stageContext, stageContext.attemptClaim), true);
    stageEnvironment.db.rows.set('users/admin-target',
      change(stageEnvironment.db.rows.get('users/admin-target')));
    assert.equal(await stageEnvironment.adapter.confirmStage(
      stageContext, stageContext.stageClaim, 'after-add', afterAdd), false);
  }
});

test('ambiguous completion commit is recovered only through exact completed replay', async () => {
  const environment = setup();
  const ready = await advanceToFinalConfirmed(environment);
  environment.db.throwAfterNextCommit = true;
  await assert.rejects(environment.adapter.complete(ready.context, final), /ambiguous commit/);
  assert.equal(environment.db.rows.get(
    `privilegedFactorOperations/${ready.op.operationId}`).operation.status, 'complete');
  const replay = await environment.adapter.prepare(input(ready.op, newFactor));
  assert.equal(replay.status, 'complete');
  assert.equal(replay.attemptClaim, null);
});

test('recovery reads two deterministic approvals and remains mechanism-required', async () => {
  const { db, coordinator, recoveryOperation, candidate } = setupRecovery();
  assert.deepEqual(await coordinator.execute(candidate),
    { status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
  assert.equal(db.rows.get('users/admin-target').disabled, true);
  assert.equal(db.rows.get('users/admin-target').accountState, 'factor-recovery-pending');
  assert.equal(db.rows.get(`privilegedFactorOperations/${recoveryOperation.operationId}`).stage,
    'mechanism-required');
  assert.deepEqual(await coordinator.execute(candidate),
    { status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
  assert.equal(db.rows.get(`privilegedFactorOperations/${recoveryOperation.operationId}`).claimedAttempts, 0);
});

test('every recovery replay reauthorizes both approvals through the shared policy', async () => {
  const mutations = [
    env => env.db.rows.set('users/admin-1',
      { ...profile('admin-1'), role: 'office', accessLevel: 'office' }),
    env => env.db.rows.set('users/admin-1', { ...profile('admin-1'), disabled: true }),
    env => { env.authUsers.get('admin-1').disabled = true; },
    env => { env.authUsers.get('admin-1').emailVerified = false; },
    env => { env.authUsers.get('admin-1').tokensValidAfterTime = new Date((now + 1) * 1000).toISOString(); },
    env => { env.authUsers.get('admin-1').multiFactor.enrolledFactors = [{ uid: 'other-factor', factorId: 'totp' }]; },
    env => {
      const key = `privilegedFactorApprovals/${env.recoveryOperation.operationId}_admin-1`;
      env.db.rows.get(key).approvedAt = now - 301;
    },
    env => {
      const key = `privilegedFactorApprovals/${env.recoveryOperation.operationId}_admin-1`;
      env.db.rows.get(key).authTime = now - 301;
    },
    env => {
      const key = `privilegedFactorApprovals/${env.recoveryOperation.operationId}_admin-2`;
      env.db.rows.get(key).action = 'emergency-recovery';
    }
  ];
  for (const mutate of mutations) {
    const environment = setupRecovery();
    await environment.coordinator.execute(environment.candidate);
    mutate(environment);
    const beforeRows = clone(Object.fromEntries(environment.db.rows));
    await assert.rejects(environment.coordinator.execute(environment.candidate), denied);
    assert.deepEqual(Object.fromEntries(environment.db.rows), beforeRows);
    assert.equal(environment.calls.revoke, 0);
  }
});

test('completed replay exact-validates every deterministic completion audit field', async () => {
  const mutations = [
    value => ({ ...value, schemaVersion: 'wrong' }),
    value => ({ ...value, extra: true }),
    value => ({ ...value, operationId: 'e'.repeat(64) }),
    value => ({ ...value, requestFingerprint: 'e'.repeat(64) }),
    value => ({ ...value, subjectUid: 'other-admin' }),
    value => ({ ...value, action: 'remove' }),
    value => ({ ...value, finalFactors: before }),
    value => ({ ...value, revoked: false }),
    value => ({ ...value, completedAt: value.completedAt + 1 }),
    value => ({ ...value, attempt: value.attempt + 1 })
  ];
  for (const mutate of mutations) {
    const environment = setup();
    const ready = await advanceToFinalConfirmed(environment);
    assert.equal(await environment.adapter.complete(ready.context, final), true);
    const key = `privilegedFactorCompletionAudit/${ready.op.operationId}`;
    environment.db.rows.set(key, mutate(environment.db.rows.get(key)));
    const callsBefore = environment.calls.revoke;
    await assert.rejects(environment.coordinator.execute(input(ready.op, newFactor)), denied);
    assert.equal(environment.calls.revoke, callsBefore);
  }
  const missing = setup();
  const ready = await advanceToFinalConfirmed(missing);
  assert.equal(await missing.adapter.complete(ready.context, final), true);
  missing.db.rows.delete(`privilegedFactorCompletionAudit/${ready.op.operationId}`);
  await assert.rejects(missing.coordinator.execute(input(ready.op, newFactor)), denied);
});

test('adapter is local and unwired with fixed deterministic collections', () => {
  assert.equal(SCHEMA_VERSION, 'P9_FACTOR_TRANSACTION_V1');
  const source = require('node:fs').readFileSync(
    new URL('../functions/privileged-factor-transaction-adapter.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /module\.exports.*index|https?:|updateUser|enrollFactor|phoneNumber|totpSecret/i);
  assert.doesNotMatch(source, /\.where\(|\.limit\(|\.orderBy\(|\.get\(\)/);
});
