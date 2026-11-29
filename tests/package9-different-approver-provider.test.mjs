import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { operationId } = require('../functions-employee-link/employee-link-transaction-adapter.js');
const { createDifferentApproverProvider } = require('../functions-employee-link/different-approver-provider.js');
const { createEmployeeLinkProductionBinding } = require('../functions-employee-link/employee-link-production-binding.js');

const baseLink = (overrides = {}) => ({ authUid: 'target-1', authEmailCanonical: 'target@example.com',
  employeeId: 'employee-1', intakeId: 'intake-1', state: 'pending-office-approval', version: 1,
  authSnapshotHash: 'a'.repeat(64), employeeSnapshotHash: 'b'.repeat(64), creatorUid: 'office-1',
  approvingUid: null, lockVersion: 1, ...overrides });
const directRequest = (overrides = {}) => ({ auth: { uid: 'admin-2' },
  data: { targetAuthUid: 'target-1', idempotencyKey: 'P8_OPERATION_123' }, ...overrides });
const recoveryRequest = (overrides = {}) => ({ auth: { uid: 'admin-2' },
  data: { targetAuthUid: 'target-1', idempotencyKey: 'P8_OPERATION_123', action: 'approve' }, ...overrides });
function fixture(link = baseLink()) {
  const reads = [];
  return { reads, requireDifferentApprover: createDifferentApproverProvider({
    readLink: async uid => { reads.push(uid); return structuredClone(link); }
  }) };
}

test('direct approval accepts one exact unlocked pending link through one named read', async () => {
  const f = fixture();
  assert.deepEqual(await f.requireDifferentApprover(directRequest(), 'direct-approve'), { allowed: true });
  assert.deepEqual(f.reads, ['target-1']);
});

test('exact same-operation locked approval recovery is accepted', async () => {
  const opId = operationId('admin-2', 'P8_OPERATION_123');
  const f = fixture(baseLink({ version: 2, approvingUid: 'admin-2', lockVersion: 2,
    operationLock: { operationId: opId, lockVersion: 2 } }));
  assert.deepEqual(await f.requireDifferentApprover(recoveryRequest(), 'approve-recovery'), { allowed: true });
  assert.deepEqual(f.reads, ['target-1']);
});

test('production binding performs exactly one named target-link read', async () => {
  const paths = [];
  const db = { doc: path => ({ get: async () => { paths.push(path); return { exists: true,
    data: () => baseLink() }; } }), runTransaction: async () => { throw new Error('unexpected transaction'); } };
  const firestore = () => db;
  firestore.FieldValue = { serverTimestamp: () => 'unused' };
  const binding = createEmployeeLinkProductionBinding({ admin: { firestore,
    auth: () => ({ getUser: async () => { throw new Error('unexpected Auth read'); } }) } });
  await binding.requireDifferentApprover(directRequest(), 'direct-approve');
  assert.deepEqual(paths, ['employeeIdentityLinks/target-1']);
});

test('malformed actor or target and unsupported contexts cause zero reads', async () => {
  for (const [request, context] of [[directRequest({ auth: { uid: 'bad/actor' } }), 'direct-approve'],
    [directRequest({ data: { targetAuthUid: '../target' } }), 'direct-approve'],
    [directRequest(), 'approve-recovery'], [recoveryRequest(), 'direct-approve'], [directRequest(), 'revoke']]) {
    const f = fixture();
    await assert.rejects(f.requireDifferentApprover(request, context), fixedDenial);
    assert.equal(f.reads.length, 0);
  }
});

test('creator or target self-approval and missing provenance deny with fixed output', async () => {
  for (const [link, request] of [[baseLink(), directRequest({ auth: { uid: 'office-1' } })],
    [baseLink(), directRequest({ auth: { uid: 'target-1' } })],
    [{ ...baseLink(), creatorUid: undefined }, directRequest()]]) {
    const f = fixture(link);
    await assert.rejects(f.requireDifferentApprover(request, 'direct-approve'), fixedDenial);
  }
});

test('missing malformed extra and wrong-state unlocked links deny', async () => {
  const links = [null, { ...baseLink(), extra: true }, { ...baseLink(), employeeId: 'bad/id' },
    { ...baseLink(), authEmailCanonical: 'TARGET@example.com' }, { ...baseLink(), state: 'active' },
    { ...baseLink(), version: '1' }, { ...baseLink(), lockVersion: 0 },
    { ...baseLink(), approvingUid: 'admin-2' }, { ...baseLink(), operationLock: { operationId: 'x', lockVersion: 1 } }];
  for (const link of links) await assert.rejects(fixture(link).requireDifferentApprover(directRequest(), 'direct-approve'), fixedDenial);
});

test('recovery denies wrong actor lock and unlocked or malformed shapes', async () => {
  const opId = operationId('admin-2', 'P8_OPERATION_123');
  const locked = baseLink({ version: 2, approvingUid: 'admin-2', lockVersion: 2,
    operationLock: { operationId: opId, lockVersion: 2 } });
  for (const link of [baseLink(), { ...locked, approvingUid: 'admin-3' },
    { ...locked, operationLock: { ...locked.operationLock, operationId: operationId('admin-3', 'P8_OPERATION_123') } },
    { ...locked, operationLock: { ...locked.operationLock, lockVersion: 1 } },
    { ...locked, operationLock: { ...locked.operationLock, extra: true } }]) {
    await assert.rejects(fixture(link).requireDifferentApprover(recoveryRequest(), 'approve-recovery'), fixedDenial);
  }
});

test('reader failures and sensitive policy details are suppressed', async () => {
  const provider = createDifferentApproverProvider({ readLink: async () => {
    throw new Error('uid=target-1 token=secret path=/employeeIdentityLinks/target-1');
  } });
  await assert.rejects(provider(directRequest(), 'direct-approve'), fixedDenial);
});

function fixedDenial(error) {
  assert.equal(error.code, 'permission-denied');
  assert.equal(error.message, 'Different creator and approver are required.');
  assert.doesNotMatch(error.message, /target|office|admin|token|employeeIdentityLinks/);
  return true;
}
