import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const reviewedHost = '127.0.0.1:8086';
const projectId = 'demo-pal-package8-employee-link-transactions';
const configuredHost = String(process.env.FIRESTORE_EMULATOR_HOST || '');
if (configuredHost && configuredHost !== reviewedHost) throw new Error(`Package 8 refuses emulator host ${configuredHost}`);
if (!projectId.startsWith('demo-')) throw new Error('Package 8 requires a Firebase demo project.');
const enabled = configuredHost === reviewedHost;

test('actual Package 8 adapter is atomic under Firestore transactions', { skip: !enabled }, async () => {
  const admin = require('../../functions/node_modules/firebase-admin');
  const { createEmployeeLinkTransactionAdapter, operationId } = require('../../functions/employee-link-transaction-adapter');
  const policyBytes = fs.readFileSync(new URL('../../functions/employee-link-policy.js', import.meta.url));
  const adapterBytes = fs.readFileSync(new URL('../../functions/employee-link-transaction-adapter.js', import.meta.url));
  assert.equal(createHash('sha256').update(policyBytes).digest('hex'), '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f');
  assert.equal(createHash('sha256').update(adapterBytes).digest('hex'), 'f5ffce29d1ba5e72bed1db7e472bd7f7a264f95830093f2c6360e5922066f33d');
  const app = admin.initializeApp({ projectId }, 'pal-package8-emulator');
  const db = app.firestore();
  const ids = { actor: 'p8-office-1', actor2: 'p8-office-2', target: 'p8-auth-1', employee: 'p8-employee-1',
    intake: 'p8-intake-1', duplicateEmployee: 'p8-employee-duplicate', duplicateIntake: 'p8-intake-duplicate' };
  const knownPaths = [
    `users/${ids.actor}`, `users/${ids.actor2}`, `users/${ids.target}`, `employees/${ids.employee}`,
    `employees/${ids.duplicateEmployee}`, `newHireIntakes/${ids.intake}`, `newHireIntakes/${ids.duplicateIntake}`,
    `employeeIdentityLinks/${ids.target}`, `employeeIdentityClaims/${ids.employee}`
  ];
  const opKeys = ['create-pending-1', 'approve-operation-2', 'revoke-operation-3', 'relink-operation-4', 'conflict-key', 'duplicate-block',
    'concurrent-office-1', 'concurrent-office-2'];
  const operationIds = new Map(opKeys.map((key, index) => [key,
    operationId(index === 7 ? ids.actor2 : ids.actor, key)]));
  for (const id of operationIds.values()) knownPaths.push(`employeeIdentityOperations/${id}`, `employeeIdentityAudit/${id}`);
  const refs = knownPaths.map(value => db.doc(value));
  const store = {
    read: async value => { const snap = await db.doc(value).get(); return snap.exists ? snap.data() : null; },
    transaction: callback => db.runTransaction(transaction => callback({
      get: async value => { const snap = await transaction.get(db.doc(value)); return snap.exists ? snap.data() : null; },
      set: (value, data) => transaction.set(db.doc(value), data),
      create: (value, data) => transaction.create(db.doc(value), data),
      countMatches: async (collection, field, value, limit) => {
        const snap = await transaction.get(db.collection(collection).where(field, '==', value).limit(limit));
        return snap.size;
      }
    }))
  };
  const auth = new Map([
    [ids.actor, { uid: ids.actor, email: 'office1@example.invalid', emailVerified: true, disabled: false, snapshot: 'a'.repeat(32) }],
    [ids.actor2, { uid: ids.actor2, email: 'office2@example.invalid', emailVerified: true, disabled: false, snapshot: 'b'.repeat(32) }],
    [ids.target, { uid: ids.target, email: 'employee@example.invalid', emailVerified: true, disabled: false, snapshot: 'c'.repeat(32) }]
  ]);
  const adapter = createEmployeeLinkTransactionAdapter({ store, authApi: { getUser: async uid => ({ ...auth.get(uid) }) },
    snapshotAuth: row => row.snapshot, snapshotEmployee: row => row.snapshot, timestamp: () => 'P8_DEMO_TIME' });
  const request = (action, version, key, actorUid = ids.actor) => ({ actor: { uid: actorUid }, target: { authUid: ids.target,
    authEmailCanonical: 'ignored@example.invalid', employeeId: ids.employee, intakeId: ids.intake,
    authSnapshotHash: 'c'.repeat(32), employeeSnapshotHash: 'd'.repeat(32) }, action, current: null,
    expectedCurrentVersion: version - 1, nextVersion: version, uniquenessKnown: true,
    activeLinksForAuth: action === 'revoke' ? 1 : 0, activeLinksForEmployee: action === 'revoke' ? 1 : 0,
    reason: 'Package 8 demo transaction evidence', correlationId: `P8_CORRELATION_${version}`, idempotencyKey: key });
  async function removeKnown() { for (const ref of refs) await ref.delete().catch(() => {}); }
  async function record(pathValue) { const snap = await db.doc(pathValue).get(); return snap.exists ? snap.data() : null; }
  async function assertPending(opId, state) {
    const [link, claim, operation, audit] = await Promise.all([
      record(`employeeIdentityLinks/${ids.target}`), record(`employeeIdentityClaims/${ids.employee}`),
      record(`employeeIdentityOperations/${opId}`), record(`employeeIdentityAudit/${opId}`)
    ]);
    assert.equal(link.state, state); assert.equal(claim.state, state); assert.equal(operation.status, 'pending');
    assert.equal(link.operationLock.operationId, opId); assert.equal(claim.operationLock.operationId, opId);
    assert.equal(audit, null);
  }
  async function assertComplete(opId, state) {
    const [link, claim, operation, audit] = await Promise.all([
      record(`employeeIdentityLinks/${ids.target}`), record(`employeeIdentityClaims/${ids.employee}`),
      record(`employeeIdentityOperations/${opId}`), record(`employeeIdentityAudit/${opId}`)
    ]);
    assert.equal(link.state, state); assert.equal(claim.state, state); assert.equal(operation.status, 'completed');
    assert.equal(Object.hasOwn(link, 'operationLock'), false); assert.equal(Object.hasOwn(claim, 'operationLock'), false);
    assert.deepEqual(operation.result, { code: 'COMPLETED', state, version: link.version });
    assert.equal(audit.operationId, opId); assert.equal(audit.result, 'COMPLETED');
    return JSON.stringify(audit);
  }
  try {
    const before = await db.getAll(...refs); assert.ok(before.every(snap => !snap.exists));
    await db.doc(`users/${ids.actor}`).create({ uid: ids.actor, email: 'office1@example.invalid', role: 'office', accountState: 'active', disabled: false });
    await db.doc(`users/${ids.actor2}`).create({ uid: ids.actor2, email: 'office2@example.invalid', role: 'office', accountState: 'active', disabled: false });
    await db.doc(`users/${ids.target}`).create({ uid: ids.target, email: 'employee@example.invalid', role: 'employee', accountState: 'active', disabled: false });
    await db.doc(`employees/${ids.employee}`).create({ id: ids.employee, emailCanonical: 'employee@example.invalid', snapshot: 'd'.repeat(32) });
    await db.doc(`newHireIntakes/${ids.intake}`).create({ id: ids.intake, emailCanonical: 'employee@example.invalid' });

    const concurrent = await Promise.allSettled([
      adapter.prepare(request('create-pending', 1, opKeys[6], ids.actor)),
      adapter.prepare(request('create-pending', 1, opKeys[7], ids.actor2))
    ]);
    assert.equal(concurrent.filter(item => item.status === 'fulfilled').length, 1);
    assert.equal(concurrent.filter(item => item.status === 'rejected').length, 1);
    const raceWinner = concurrent.find(item => item.status === 'fulfilled').value;
    const raceLoserId = operationIds.get(concurrent[0].status === 'rejected' ? opKeys[6] : opKeys[7]);
    assert.equal(await record(`employeeIdentityOperations/${raceLoserId}`), null);
    assert.equal(await record(`employeeIdentityAudit/${raceLoserId}`), null);
    await db.doc(`employeeIdentityLinks/${ids.target}`).delete();
    await db.doc(`employeeIdentityClaims/${ids.employee}`).delete();
    await db.doc(`employeeIdentityOperations/${raceWinner.operationId}`).delete();

    const pending = await adapter.prepare(request('create-pending', 1, opKeys[0]));
    await assertPending(pending.operationId, 'pending-office-approval');
    assert.equal((await adapter.prepare(request('create-pending', 1, opKeys[0]))).replay, 'RESUME_EXACT_PENDING');
    await assert.rejects(adapter.prepare(request('create-pending', 1, opKeys[4])), /OPERATION_LOCK_CONFLICT/);
    await adapter.finish(pending.operationId);
    await assertComplete(pending.operationId, 'pending-office-approval');
    const approved = await adapter.prepare(request('approve', 2, opKeys[1])); await assertPending(approved.operationId, 'pending-office-approval');
    await db.doc(`employees/${ids.duplicateEmployee}`).create({ id: ids.duplicateEmployee,
      emailCanonical: 'employee@example.invalid', snapshot: 'e'.repeat(32) });
    await assert.rejects(adapter.finish(approved.operationId), /FINAL_EVIDENCE_MISMATCH/);
    await assertPending(approved.operationId, 'pending-office-approval');
    await db.doc(`employees/${ids.duplicateEmployee}`).delete();
    await adapter.finish(approved.operationId);
    const approvedAudit = await assertComplete(approved.operationId, 'active');
    const replay = await adapter.finish(approved.operationId); assert.equal(replay.state, 'active');
    assert.equal(JSON.stringify(await record(`employeeIdentityAudit/${approved.operationId}`)), approvedAudit);
    const revoked = await adapter.prepare(request('revoke', 3, opKeys[2]));
    await assertPending(revoked.operationId, 'revoked');
    await db.doc(`newHireIntakes/${ids.duplicateIntake}`).create({ id: ids.duplicateIntake,
      emailCanonical: 'employee@example.invalid' });
    await assert.rejects(adapter.finish(revoked.operationId), /FINAL_EVIDENCE_MISMATCH/);
    await assertPending(revoked.operationId, 'revoked');
    await db.doc(`newHireIntakes/${ids.duplicateIntake}`).delete();
    await adapter.finish(revoked.operationId);
    await assertComplete(revoked.operationId, 'revoked');
    const relink = await adapter.prepare(request('relink', 4, opKeys[3]));
    await db.doc(`employeeIdentityAudit/${relink.operationId}`).create({ collision: true });
    await assert.rejects(adapter.finish(relink.operationId));
    assert.equal((await record(`employeeIdentityOperations/${relink.operationId}`)).status, 'pending');
    assert.equal((await record(`employeeIdentityLinks/${ids.target}`)).state, 'pending-office-approval');
    await db.doc(`employeeIdentityAudit/${relink.operationId}`).delete();
    await assertPending(relink.operationId, 'pending-office-approval');
    await adapter.finish(relink.operationId);
    await assertComplete(relink.operationId, 'active');
    await db.doc(`employees/${ids.duplicateEmployee}`).create({ id: ids.duplicateEmployee,
      emailCanonical: 'employee@example.invalid', snapshot: 'e'.repeat(32) });
    await assert.rejects(adapter.prepare(request('revoke', 5, opKeys[5])), /EMPLOYEE_EVIDENCE_MISMATCH/);
  } finally {
    await removeKnown();
    const after = await db.getAll(...refs); assert.ok(after.every(snap => !snap.exists));
    await app.delete();
  }
});
