import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';

const require = createRequire(import.meta.url);
const admin = require('../../functions/node_modules/firebase-admin');
const { createAccountAdminTransactionAdapter } = require('../../functions/account-admin-transaction-adapter');
const workflow = require('../../functions/account-admin-workflow');

const reviewedEmulatorHost = '127.0.0.1:8085';
const configuredEmulatorHost = String(process.env.FIRESTORE_EMULATOR_HOST || '');
const enabled = configuredEmulatorHost === reviewedEmulatorHost;
const projectId = 'demo-pal-package7-account-transactions';

const digestOperation = key => createHash('sha256').update(`admin-1:${key}`).digest('hex');
function exactManifest(db, keys) {
  return [db.collection('users').doc('admin-1'), db.collection('users').doc('target-1'),
    ...keys.flatMap(key => { const id = digestOperation(key); return [
      db.collection('accountAdminOperations').doc(id), db.collection('accountAdminAudit').doc(id)]; })];
}
async function requireExactAbsence(refs) {
  const snapshots = await Promise.all(refs.map(ref => ref.get()));
  if (snapshots.some(snapshot => snapshot.exists)) throw new Error('Known emulator test path is not empty.');
}
async function deleteExactManifest(refs) {
  await Promise.all(refs.map(ref => ref.delete()));
}

if (configuredEmulatorHost && configuredEmulatorHost !== reviewedEmulatorHost) {
  throw new Error(`Package 7 transaction test refuses unreviewed Firestore emulator host: ${configuredEmulatorHost}`);
}

test('real account adapter keeps prepare denied and commits profile audit result and unlock atomically', { skip: !enabled }, async () => {
  if (!projectId.startsWith('demo-')) throw new Error('Transaction test must use a Firebase demo project.');
  const app = admin.initializeApp({ projectId }, `pal-package7-${Date.now()}`);
  const db = app.firestore();
  const authUsers = new Map([
    ['admin-1', { uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
      tokensValidAfterTime: new Date(0).toISOString(),
      multiFactor: { enrolledFactors: [{ uid: 'actor-factor', factorId: 'totp' }] } }],
    ['target-1', { uid: 'target-1', email: 'target@example.invalid', emailVerified: true, disabled: false,
      multiFactor: { enrolledFactors: [{ uid: 'target-factor', factorId: 'totp' }] } }]
  ]);
  const authApi = { getUser: async uid => {
    const value = authUsers.get(uid);
    if (!value) throw new Error('Synthetic Auth user missing.');
    return { ...value };
  } };
  const adapter = createAccountAdminTransactionAdapter({ db, authApi, fieldValue: admin.firestore.FieldValue,
    bootstrapEmails: new Set(), cleanEmail: value => String(value || '').trim().toLowerCase() });
  const actorProfile = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
    admin: true, isAdmin: true, disabled: false, accountState: 'active' };
  const targetProfile = { uid: 'target-1', email: 'target@example.invalid', role: 'employee', accessLevel: 'employee',
    admin: false, isAdmin: false, disabled: false, accountState: 'active' };
  const auth = { uid: 'admin-1', token: { email: 'admin@example.invalid', email_verified: true } };
  const actor = { uid: 'admin-1', email: 'admin@example.invalid' };
  const privilegedEvidence = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', factorType: 'totp',
    factorUid: 'actor-factor', authTime: 100, ageSeconds: 60 };
  const request = { targetUid: 'target-1', nextRole: 'admin', reason: 'PAL synthetic transaction test',
    idempotencyKey: 'PAL_P7_TXN_1234567890' };
  const ownedRefs = exactManifest(db, [request.idempotencyKey, 'PAL_P7_TXN_CONFLICT1']);
  let ownsManifest = false;
  try {
    await requireExactAbsence(ownedRefs);
    ownsManifest = true;
    await db.collection('users').doc('admin-1').set(actorProfile);
    await db.collection('users').doc('target-1').set(targetProfile);

    const prepared = await adapter.begin(auth, request, 'assign-role', actor, privilegedEvidence);
    let target = (await db.collection('users').doc('target-1').get()).data();
    let operation = (await prepared.operationRef.get()).data();
    assert.equal(target.role, 'employee');
    assert.equal(target.disabled, true);
    assert.equal(target.accountState, 'role-change-pending');
    assert.equal(operation.status, 'pending');
    assert.equal((await prepared.auditRef.get()).exists, false);

    const resumed = await adapter.begin(auth, request, 'assign-role', actor, privilegedEvidence);
    assert.equal(resumed.prepared.resumed, true);
    await assert.rejects(adapter.begin(auth, { ...request, idempotencyKey: 'PAL_P7_TXN_CONFLICT1' },
      'assign-role', actor, privilegedEvidence), /already active/);

    authUsers.set('target-1', { ...authUsers.get('target-1'), disabled: true });
    await assert.rejects(adapter.finish(prepared, 'active'), /not verified and active/);
    assert.equal((await prepared.operationRef.get()).data().status, 'pending');
    assert.equal((await prepared.auditRef.get()).exists, false);

    authUsers.set('target-1', { ...authUsers.get('target-1'), disabled: false });
    await db.collection('users').doc('target-1').update({ accountState: 'disable-pending' });
    await assert.rejects(adapter.finish(prepared, 'active'), /Stale/);
    await db.collection('users').doc('target-1').set({ ...targetProfile,
      disabled: true, accountState: 'role-change-pending', accountAdminLock: target.accountAdminLock,
      accountAdminVersion: target.accountAdminVersion, accessUpdatedBy: 'admin-1' });

    const result = await adapter.finish(prepared, 'active');
    assert.equal(result.status, 'complete');
    target = (await db.collection('users').doc('target-1').get()).data();
    operation = (await prepared.operationRef.get()).data();
    const audit = (await prepared.auditRef.get()).data();
    assert.equal(target.role, 'admin');
    assert.equal(target.accountState, 'active');
    assert.equal(target.disabled, false);
    assert.equal(Object.hasOwn(target, 'accountAdminLock'), false);
    assert.equal(operation.status, 'complete');
    assert.equal(operation.result.finalState, 'active');
    assert.equal(audit.action, 'assign-role');
    assert.equal(audit.actorUid, 'admin-1');

    const duplicate = await adapter.begin(auth, request, 'assign-role', actor, privilegedEvidence);
    assert.equal(duplicate.prepared.duplicate, true);
  } finally {
    if (ownsManifest) {
      await deleteExactManifest(ownedRefs);
      await requireExactAbsence(ownedRefs);
    }
    await app.delete();
  }
});

test('modified lifecycle coordinator and adapter fail closed across emulator recovery and corruption rows',
  { skip: !enabled }, async () => {
  const app = admin.initializeApp({ projectId }, `pal-package9-lifecycle-${Date.now()}`);
  const firestore = app.firestore();
  const authUsers = new Map();
  let failNextTransaction = false;
  const db = {
    collection: name => firestore.collection(name),
    runTransaction: callback => firestore.runTransaction(async transaction => {
      const result = await callback(transaction);
      if (failNextTransaction) { failNextTransaction = false; throw new Error('synthetic transaction abort'); }
      return result;
    })
  };
  const authApi = { getUser: async uid => {
    const value = authUsers.get(uid);
    if (!value) throw new Error('Synthetic Auth user missing.');
    return structuredClone(value);
  } };
  const adapter = createAccountAdminTransactionAdapter({ db, authApi, fieldValue: admin.firestore.FieldValue,
    bootstrapEmails: new Set(), cleanEmail: value => String(value || '').trim().toLowerCase() });
  const actor = { uid: 'admin-1', email: 'admin@example.invalid' };
  const privilegedEvidence = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', factorType: 'totp',
    factorUid: 'actor-factor', authTime: 100, ageSeconds: 60 };
  const auth = { uid: 'admin-1', token: { email: 'admin@example.invalid', email_verified: true } };
  const actorProfile = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
    admin: true, isAdmin: true, disabled: false, accountState: 'active' };
  const targetProfile = { uid: 'target-1', email: 'target@example.invalid', role: 'employee', accessLevel: 'employee',
    admin: false, isAdmin: false, disabled: false, accountState: 'active', accountAdminVersion: 0 };
  const exactTargetFactors = [{ uid: 'target-factor', factorId: 'totp' }];
  const request = key => ({ targetUid: 'target-1', nextRole: 'admin',
    reason: 'PAL emulator privileged lifecycle test', idempotencyKey: key });
  let beforeFinish = null;
  const calls = { update: 0, revoke: 0, finish: 0 };
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: (authContext, data, action) => adapter.begin(authContext, data, action, actor, privilegedEvidence),
    updateAuth: async (uid, update) => { calls.update += 1; Object.assign(authUsers.get(uid), update); },
    revokeTokens: async () => { calls.revoke += 1; },
    finish: async (context, state) => { calls.finish += 1;
      if (beforeFinish) { const hook = beforeFinish; beforeFinish = null; await hook(); }
      return adapter.finish(context, state); }
  });
  const operationId = key => digestOperation(key);
  const refs = key => ({ operation: firestore.collection('accountAdminOperations').doc(operationId(key)),
    audit: firestore.collection('accountAdminAudit').doc(operationId(key)),
    target: firestore.collection('users').doc('target-1') });
  const ownedKeys = ['PAL_P9_EMULATOR_RECOVERY_1', 'PAL_P9_EMULATOR_CORRUPT_RESULT',
    'PAL_P9_EMULATOR_CORRUPT_AUDIT', 'PAL_P9_EMULATOR_AUDIT_COLLISION',
    'PAL_P9_EMULATOR_CONCURRENT_1', 'PAL_P9_EMULATOR_CONCURRENT_2',
    'PAL_P9_EMULATOR_PREPARE_ABORT', 'PAL_P9_EMULATOR_FINISH_ABORT'];
  const ownedRefs = exactManifest(firestore, ownedKeys);
  let firstReset = true;
  let ownsManifest = false;
  async function reset() {
    if (firstReset) firstReset = false;
    else await deleteExactManifest(ownedRefs);
    await requireExactAbsence(ownedRefs);
    ownsManifest = true;
    await firestore.collection('users').doc('admin-1').set(actorProfile);
    await firestore.collection('users').doc('target-1').set(targetProfile);
    authUsers.clear();
    authUsers.set('admin-1', { uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
      tokensValidAfterTime: new Date(0).toISOString(),
      multiFactor: { enrolledFactors: [{ uid: 'actor-factor', factorId: 'totp' }] } });
    authUsers.set('target-1', { uid: 'target-1', email: 'target@example.invalid', emailVerified: true,
      disabled: false, multiFactor: { enrolledFactors: structuredClone(exactTargetFactors) } });
    calls.update = 0; calls.revoke = 0; calls.finish = 0; beforeFinish = null; failNextTransaction = false;
  }
  try {
    const recoveryKey = 'PAL_P9_EMULATOR_RECOVERY_1';
    await reset();
    const recoveryRefs = refs(recoveryKey);
    assert.equal((await recoveryRefs.operation.get()).exists, false);
    assert.equal((await recoveryRefs.audit.get()).exists, false);
    assert.equal(Object.hasOwn((await recoveryRefs.target.get()).data(), 'accountAdminLock'), false);
    beforeFinish = () => { authUsers.get('target-1').multiFactor.enrolledFactors = []; };
    await assert.rejects(coordinate({ auth, data: request(recoveryKey), action: 'assign-role' }), /target MFA/);
    let pending = (await recoveryRefs.target.get()).data();
    assert.equal(pending.accountState, 'role-change-pending');
    assert.equal(Boolean(pending.accountAdminLock), true);
    assert.equal((await recoveryRefs.operation.get()).data().status, 'pending');
    assert.equal((await recoveryRefs.audit.get()).exists, false);
    authUsers.get('target-1').multiFactor.enrolledFactors = structuredClone(exactTargetFactors);
    await coordinate({ auth, data: request(recoveryKey), action: 'assign-role' });
    const completedCalls = { ...calls };
    assert.equal((await recoveryRefs.target.get()).data().role, 'admin');
    assert.equal(Object.hasOwn((await recoveryRefs.target.get()).data(), 'accountAdminLock'), false);
    assert.equal((await recoveryRefs.operation.get()).data().status, 'complete');
    assert.equal((await recoveryRefs.audit.get()).exists, true);
    const replay = await coordinate({ auth, data: request(recoveryKey), action: 'assign-role' });
    assert.equal(replay.duplicate, true);
    assert.deepEqual(calls, completedCalls);

    for (const corrupt of ['result', 'audit']) {
      await reset();
      const key = `PAL_P9_EMULATOR_CORRUPT_${corrupt.toUpperCase()}`;
      const item = refs(key);
      await coordinate({ auth, data: request(key), action: 'assign-role' });
      if (corrupt === 'result') await item.operation.update({ 'result.secret': 'factor-secret' });
      else await item.audit.update({ actorUid: 'other-admin' });
      const before = { ...calls };
      await assert.rejects(coordinate({ auth, data: request(key), action: 'assign-role' }), /Completed account/);
      assert.deepEqual(calls, before);
    }

    await reset();
    const collisionKey = 'PAL_P9_EMULATOR_AUDIT_COLLISION';
    const collision = refs(collisionKey);
    await collision.audit.set({ unexpected: true });
    await assert.rejects(adapter.begin(auth, request(collisionKey), 'assign-role', actor, privilegedEvidence), /audit conflict/i);
    assert.equal((await collision.operation.get()).exists, false);
    assert.equal((await collision.target.get()).data().accountState, 'active');

    await reset();
    const firstKey = 'PAL_P9_EMULATOR_CONCURRENT_1';
    const secondKey = 'PAL_P9_EMULATOR_CONCURRENT_2';
    const concurrent = await Promise.allSettled([
      adapter.begin(auth, request(firstKey), 'assign-role', actor, privilegedEvidence),
      adapter.begin(auth, request(secondKey), 'assign-role', actor, privilegedEvidence)
    ]);
    assert.equal(concurrent.filter(item => item.status === 'fulfilled').length, 1);
    assert.equal(concurrent.filter(item => item.status === 'rejected').length, 1);
    const concurrentOperations = await Promise.all([refs(firstKey).operation.get(), refs(secondKey).operation.get()]);
    const concurrentAudits = await Promise.all([refs(firstKey).audit.get(), refs(secondKey).audit.get()]);
    assert.equal(concurrentOperations.filter(snapshot => snapshot.exists).length, 1);
    assert.equal(concurrentAudits.some(snapshot => snapshot.exists), false);

    await reset();
    const prepareAbortKey = 'PAL_P9_EMULATOR_PREPARE_ABORT';
    failNextTransaction = true;
    await assert.rejects(adapter.begin(auth, request(prepareAbortKey), 'assign-role', actor, privilegedEvidence), /transaction abort/);
    const prepareAbort = refs(prepareAbortKey);
    assert.equal((await prepareAbort.operation.get()).exists, false);
    assert.equal((await prepareAbort.audit.get()).exists, false);
    assert.equal((await prepareAbort.target.get()).data().accountState, 'active');

    await reset();
    const finishAbortKey = 'PAL_P9_EMULATOR_FINISH_ABORT';
    const prepared = await adapter.begin(auth, request(finishAbortKey), 'assign-role', actor, privilegedEvidence);
    failNextTransaction = true;
    await assert.rejects(adapter.finish(prepared, 'active'), /transaction abort/);
    const finishAbort = refs(finishAbortKey);
    pending = (await finishAbort.target.get()).data();
    assert.equal(pending.accountState, 'role-change-pending');
    assert.equal(Boolean(pending.accountAdminLock), true);
    assert.equal((await finishAbort.operation.get()).data().status, 'pending');
    assert.equal((await finishAbort.audit.get()).exists, false);
    await adapter.finish(prepared, 'active');
    assert.equal((await finishAbort.operation.get()).data().status, 'complete');
  } finally {
    if (ownsManifest) {
      await deleteExactManifest(ownedRefs);
      await requireExactAbsence(ownedRefs);
    }
    await app.delete();
  }
  console.log('PAL_PACKAGE9_ACCOUNT_LIFECYCLE_MATRIX_COMPLETE');
});
