import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorOperationCoordinator } =
  require('../../functions/privileged-factor-operation-coordinator');
const { createPrivilegedFactorTransactionAdapter } =
  require('../../functions/privileged-factor-transaction-adapter');
const { createPrivilegedFactorRecoveryTransactionAdapter, PROOF_SCHEMA } =
  require('../../functions/privileged-factor-recovery-transaction-adapter');
const { createPrivilegedFactorRecoveryMechanism, RECOVERY_CODE_PROVIDER } =
  require('../../functions/privileged-factor-recovery-mechanism');
const { derivePrivilegedFactorOperationId } =
  require('../../functions/privileged-factor-recovery-policy');

const reviewedEmulatorHost = '127.0.0.1:8087';
const configuredEmulatorHost = String(process.env.FIRESTORE_EMULATOR_HOST || '');
const enabled = configuredEmulatorHost === reviewedEmulatorHost;
const projectId = 'demo-pal-package9-factor-transactions';
const now = 2_000_000_000;
const oldFactor = Object.freeze({ uid: 'old-factor', factorId: 'totp' });
const newFactor = Object.freeze({ uid: 'new-factor', factorId: 'totp' });
const before = Object.freeze([oldFactor]);
const afterAdd = Object.freeze([newFactor, oldFactor]);
const final = Object.freeze([newFactor]);
function loadAdmin() {
  const root = process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if (typeof root !== 'string' || !path.isAbsolute(root)) {
    throw new Error('Exact Package 9 dependency root is required.');
  }
  return require(path.join(root, 'node_modules', 'firebase-admin'));
}

if (configuredEmulatorHost && configuredEmulatorHost !== reviewedEmulatorHost) {
  throw new Error('Package 9 factor matrix refuses unreviewed Firestore emulator host.');
}
const clone = value => structuredClone(value);
const profile = uid => ({ uid, email: `${uid}@example.invalid`, role: 'admin', accessLevel: 'admin', accountState: 'active', disabled: false });
const authUser = (uid, enrolledFactors = before) => ({ uid, email: `${uid}@example.invalid`, disabled: false, emailVerified: true,
  tokensValidAfterTime: new Date((now - 3600) * 1000).toISOString(),
  multiFactor: { enrolledFactors: clone(enrolledFactors) } });
function operation(action = 'replace', suffix = '1234') {
  const draft = { idempotencyKey: `PAL_FACTOR_EMULATOR_${suffix}`, oldFactorUid: 'old-factor', newFactor };
  return { operationId: derivePrivilegedFactorOperationId({ subjectUid: 'admin-target',
    subjectRole: 'admin', subjectAccessLevel: 'admin', action, oldFactorUid: draft.oldFactorUid,
    newFactor: draft.newFactor, beforeFactors: before, idempotencyKey: draft.idempotencyKey }), ...draft };
}
const input = (op, sessionFactor = oldFactor) => ({ request: { action: op.action || 'replace',
  subjectUid: 'admin-target', actorSession: { uid: 'admin-target', authTime: now - 60,
    factorUid: sessionFactor.uid, factorId: sessionFactor.factorId },
  approvalUids: [], operation: { operationId: op.operationId, idempotencyKey: op.idempotencyKey,
    oldFactorUid: op.oldFactorUid, newFactor: op.newFactor } }, receipts: [] });
const receipt = (op, stage) => ({ operationId: op.operationId, requestFingerprint: op.operationId,
  subjectUid: 'admin-target', stage, issuedAt: now - 10, expiresAt: now + 100,
  nonce: `abcdefghijklmnopqrstuv-${stage}` });
function refs(db, opIds, approvalIds = []) {
  return [db.collection('users').doc('admin-target'), db.collection('users').doc('admin-1'),
    db.collection('users').doc('admin-2'),
    ...opIds.flatMap(id => [
      db.collection('privilegedFactorOperations').doc(id),
      db.collection('privilegedFactorPrepareAudit').doc(id),
      db.collection('privilegedFactorCompletionAudit').doc(id),
      db.collection('privilegedFactorRecoveryProofIssuance').doc(id),
      db.collection('privilegedFactorRecoveryClaims').doc(id),
      db.collection('privilegedFactorRecoveryAudit').doc(id),
      db.collection('privilegedFactorRecoveryResumeJobs').doc(id)
    ]),
    ...approvalIds.map(id => db.collection('privilegedFactorApprovals').doc(id))];
}
async function requireAbsent(items) {
  const snapshots = await Promise.all(items.map(ref => ref.get()));
  if (snapshots.some(snapshot => snapshot.exists)) throw new Error('Exact factor manifest was not empty.');
}
async function deleteManifest(items) {
  await Promise.all(items.map(ref => ref.delete()));
}
function boundary(db, authUsers) {
  let throwAfterCommit = false;
  let abortBeforeCommit = false;
  const wrappedDb = {
    collection: name => db.collection(name),
    runTransaction: async callback => {
      const result = await db.runTransaction(async transaction => {
        const value = await callback(transaction);
        if (abortBeforeCommit) { abortBeforeCommit = false; throw new Error('synthetic transaction abort'); }
        return value;
      });
      if (throwAfterCommit) { throwAfterCommit = false; throw new Error('synthetic ambiguous commit'); }
      return result;
    }
  };
  const calls = { auth: 0, verify: 0, revoke: 0 };
  const authApi = {
    getUser: async uid => { calls.auth += 1; return clone(authUsers.get(uid)); },
    revokeRefreshTokens: async () => { calls.revoke += 1; }
  };
  const adapter = createPrivilegedFactorTransactionAdapter({ db: wrappedDb, authApi, now: () => now });
  const coordinator = createPrivilegedFactorOperationCoordinator({ adapter, authApi, now: () => now,
    receiptVerifier: { verify: async () => { calls.verify += 1; return true; } } });
  return { adapter, coordinator, authApi, calls,
    throwAfterCommit: () => { throwAfterCommit = true; },
    abortBeforeCommit: () => { abortBeforeCommit = true; } };
}

test('actual factor adapter uses atomic CAS and exact ambiguous stage/completion replay',
  { skip: !enabled }, async () => {
    if (!projectId.startsWith('demo-')) throw new Error('Factor transaction matrix requires demo project.');
    const admin = loadAdmin();
    const app = admin.initializeApp({ projectId }, `pal-package9-factor-a-${Date.now()}`);
    const db = app.firestore();
    const op = operation('replace', 'REPLACE_1234');
    const manifest = refs(db, [op.operationId]);
    let ownsManifest = false;
    try {
      await requireAbsent(manifest); ownsManifest = true;
      await db.collection('users').doc('admin-target').set(profile('admin-target'));
      const authUsers = new Map([['admin-target', authUser('admin-target')]]);
      const runtime = boundary(db, authUsers);
      const addInput = input(op);
      await runtime.adapter.prepare(addInput);
      const addContext = await runtime.adapter.prepare(addInput);
      const claims = await Promise.all([
        runtime.adapter.claimAttempt(addContext, addContext.attemptClaim),
        runtime.adapter.claimAttempt(addContext, addContext.attemptClaim)
      ]);
      assert.deepEqual(claims.sort(), [false, true]);
      authUsers.set('admin-target', authUser('admin-target', afterAdd));
      runtime.throwAfterCommit();
      await assert.rejects(runtime.adapter.confirmStage(
        addContext, addContext.stageClaim, 'after-add', afterAdd), /ambiguous commit/);
      addInput.receipts = [receipt(op, 'after-add')];
      assert.deepEqual(await runtime.coordinator.execute(addInput),
        { status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
      assert.equal((await db.collection('privilegedFactorOperations').doc(op.operationId).get())
        .data().claimedAttempts, 1);

      authUsers.set('admin-target', authUser('admin-target', final));
      const removeInput = input(op, newFactor); removeInput.receipts = [receipt(op, 'after-remove')];
      const removeContext = await runtime.adapter.prepare(removeInput);
      assert.equal(await runtime.adapter.claimAttempt(removeContext, removeContext.attemptClaim), true);
      assert.equal(await runtime.adapter.confirmStage(
        removeContext, removeContext.stageClaim, 'after-remove', final), true);
      await runtime.authApi?.revokeRefreshTokens?.('admin-target');
      runtime.throwAfterCommit();
      await assert.rejects(runtime.adapter.complete(removeContext, final), /ambiguous commit/);
      const replay = input(op, newFactor);
      assert.deepEqual(await runtime.coordinator.execute(replay), { status: 'complete', duplicate: true });
      const stored = (await db.collection('privilegedFactorOperations').doc(op.operationId).get()).data();
      assert.equal(stored.stage, 'complete');
      assert.equal(stored.operation.status, 'complete');
      assert.equal((await db.collection('privilegedFactorCompletionAudit').doc(op.operationId).get()).exists, true);
      assert.equal((await db.collection('users').doc('admin-target').get()).data().factorOperationLock, null);
      const completionRef = db.collection('privilegedFactorCompletionAudit').doc(op.operationId);
      await completionRef.update({ extra: true });
      const revokeBeforeCorruption = runtime.calls.revoke;
      await assert.rejects(runtime.coordinator.execute(replay), /denied/i);
      assert.equal(runtime.calls.revoke, revokeBeforeCorruption);
      await completionRef.update({ extra: admin.firestore.FieldValue.delete() });
    } finally {
      if (ownsManifest) { await deleteManifest(manifest); await requireAbsent(manifest); }
      await app.delete();
    }
  });

test('actual factor adapter keeps recovery drift corruption and abort rows fail closed',
  { skip: !enabled }, async () => {
    const admin = loadAdmin();
    const app = admin.initializeApp({ projectId }, `pal-package9-factor-b-${Date.now()}`);
    const db = app.firestore();
    const recovery = { ...operation('lost-factor-recovery', 'RECOVERY_1234'), action: 'lost-factor-recovery' };
    const abort = operation('replace', 'ABORT_123456');
    const corruptAudit = operation('replace', 'CORRUPT_AUDIT_1');
    const corruptLock = operation('replace', 'CORRUPT_LOCK_12');
    const approvalIds = ['admin-1', 'admin-2'].map(uid => `${recovery.operationId}_${uid}`);
    const manifest = refs(db, [recovery.operationId, abort.operationId,
      corruptAudit.operationId, corruptLock.operationId], approvalIds);
    let ownsManifest = false;
    try {
      await requireAbsent(manifest); ownsManifest = true;
      await Promise.all(['admin-target', 'admin-1', 'admin-2'].map(uid =>
        db.collection('users').doc(uid).set(profile(uid))));
      const authUsers = new Map([
        ['admin-target', authUser('admin-target')],
        ['admin-1', authUser('admin-1', [{ uid: 'admin-1-factor', factorId: 'totp' }])],
        ['admin-2', authUser('admin-2', [{ uid: 'admin-2-factor', factorId: 'totp' }])]
      ]);
      for (const uid of ['admin-1', 'admin-2']) {
        await db.collection('privilegedFactorApprovals').doc(`${recovery.operationId}_${uid}`).set({
          operationId: recovery.operationId, requestFingerprint: recovery.operationId,
          subjectUid: 'admin-target', action: recovery.action, adminUid: uid,
          approvedAt: now - 30, authTime: now - 60, factorUid: `${uid}-factor`, factorId: 'totp'
        });
      }
      const runtime = boundary(db, authUsers);
      const recoveryInput = { request: { action: recovery.action, subjectUid: 'admin-target',
        actorSession: null, approvalUids: ['admin-1', 'admin-2'],
        operation: { operationId: recovery.operationId, idempotencyKey: recovery.idempotencyKey,
          oldFactorUid: recovery.oldFactorUid, newFactor: recovery.newFactor } }, receipts: [] };
      assert.deepEqual(await runtime.coordinator.execute(recoveryInput),
        { status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
      const operationRef = db.collection('privilegedFactorOperations').doc(recovery.operationId);
      const operationBefore = (await operationRef.get()).data();
      const approvalRef = db.collection('privilegedFactorApprovals')
        .doc(`${recovery.operationId}_admin-1`);
      const driftRows = [
        async () => db.collection('users').doc('admin-1').update({ role: 'office', accessLevel: 'office' }),
        async () => { authUsers.get('admin-1').disabled = true; },
        async () => { authUsers.get('admin-1').emailVerified = false; },
        async () => { authUsers.get('admin-1').tokensValidAfterTime = new Date((now + 1) * 1000).toISOString(); },
        async () => { authUsers.get('admin-1').multiFactor.enrolledFactors =
          [{ uid: 'other-factor', factorId: 'totp' }]; },
        async () => approvalRef.update({ approvedAt: now - 301 })
      ];
      for (const drift of driftRows) {
        await drift();
        await assert.rejects(runtime.coordinator.execute(recoveryInput), /denied/i);
        assert.deepEqual((await operationRef.get()).data(), operationBefore);
        await db.collection('users').doc('admin-1').set(profile('admin-1'));
        authUsers.set('admin-1', authUser('admin-1', [{ uid: 'admin-1-factor', factorId: 'totp' }]));
        await approvalRef.update({ approvedAt: now - 30 });
      }
      assert.equal(runtime.calls.revoke, 0);

      await db.collection('users').doc('admin-target').set(profile('admin-target'));
      const auditInput = input(corruptAudit);
      const auditContext = await runtime.adapter.prepare(auditInput);
      const auditRef = db.collection('privilegedFactorPrepareAudit').doc(corruptAudit.operationId);
      await auditRef.update({ extra: true });
      await assert.rejects(runtime.adapter.claimAttempt(auditContext, auditContext.attemptClaim), /denied/i);
      assert.equal((await db.collection('privilegedFactorOperations')
        .doc(corruptAudit.operationId).get()).data().claimedAttempts, 0);
      await Promise.all([
        db.collection('privilegedFactorOperations').doc(corruptAudit.operationId).delete(),
        auditRef.delete()
      ]);
      await db.collection('users').doc('admin-target').set(profile('admin-target'));

      const lockInput = input(corruptLock);
      const lockContext = await runtime.adapter.prepare(lockInput);
      await db.collection('users').doc('admin-target').update({ 'factorOperationLock.extra': true });
      assert.equal(await runtime.adapter.claimAttempt(lockContext, lockContext.attemptClaim), false);
      assert.equal((await db.collection('privilegedFactorOperations')
        .doc(corruptLock.operationId).get()).data().claimedAttempts, 0);
      await Promise.all([
        db.collection('privilegedFactorOperations').doc(corruptLock.operationId).delete(),
        db.collection('privilegedFactorPrepareAudit').doc(corruptLock.operationId).delete()
      ]);
      await db.collection('users').doc('admin-target').set(profile('admin-target'));

      const abortInput = input(abort);
      runtime.abortBeforeCommit();
      await assert.rejects(runtime.adapter.prepare(abortInput), /denied|abort/i);
      assert.equal((await db.collection('privilegedFactorOperations').doc(abort.operationId).get()).exists, false);
      assert.equal((await db.collection('privilegedFactorPrepareAudit').doc(abort.operationId).get()).exists, false);
      assert.equal((await db.collection('users').doc('admin-target').get()).data().factorOperationLock, undefined);
    } finally {
      if (ownsManifest) { await deleteManifest(manifest); await requireAbsent(manifest); }
      await app.delete();
    }
    console.log('PAL_PACKAGE9_FACTOR_TRANSACTION_MATRIX_COMPLETE');
  });

test('actual recovery adapter atomically claims proof and resumes partial reset',
  { skip: !enabled }, async () => {
    const admin = loadAdmin();
    const app = admin.initializeApp({ projectId }, `pal-package9-factor-recovery-${Date.now()}`);
    const db = app.firestore();
    const recovery = { ...operation('lost-factor-recovery', 'RECOVERY_ADAPTER_1'), action: 'lost-factor-recovery' };
    const proofId = 'SERVER_RECOVERY_PROOF_123456';
    const approvalIds = ['admin-1', 'admin-2'].map(uid => `${recovery.operationId}_${uid}`);
    const manifest = [...refs(db, [recovery.operationId], approvalIds),
      db.collection('privilegedFactorRecoveryProofs').doc(proofId)];
    let ownsManifest = false;
    try {
      await requireAbsent(manifest); ownsManifest = true;
      await Promise.all(['admin-target', 'admin-1', 'admin-2'].map(uid =>
        db.collection('users').doc(uid).set(profile(uid))));
      const authUsers = new Map([
        ['admin-target', authUser('admin-target')],
        ['admin-1', authUser('admin-1', [{ uid: 'admin-1-factor', factorId: 'totp' }])],
        ['admin-2', authUser('admin-2', [{ uid: 'admin-2-factor', factorId: 'totp' }])]
      ]);
      for (const uid of ['admin-1', 'admin-2']) {
        await db.collection('privilegedFactorApprovals').doc(`${recovery.operationId}_${uid}`).set({
          operationId: recovery.operationId, requestFingerprint: recovery.operationId,
          subjectUid: 'admin-target', action: recovery.action, adminUid: uid,
          approvedAt: now - 30, authTime: now - 60, factorUid: `${uid}-factor`, factorId: 'totp'
        });
      }
      const initial = boundary(db, authUsers);
      const initialInput = { request: { action: recovery.action, subjectUid: 'admin-target', actorSession: null,
        approvalUids: ['admin-1', 'admin-2'], operation: { operationId: recovery.operationId,
          idempotencyKey: recovery.idempotencyKey, oldFactorUid: recovery.oldFactorUid,
          newFactor: recovery.newFactor } }, receipts: [] };
      assert.deepEqual(await initial.coordinator.execute(initialInput),
        { status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
      await db.collection('privilegedFactorRecoveryProofs').doc(proofId).set({ schemaVersion: PROOF_SCHEMA,
        proofId, kind: 'recovery-code', operationId: recovery.operationId,
        requestFingerprint: recovery.operationId, subjectUid: 'admin-target', verifiedAt: now,
        expiresAt: now + 100, verifierUid: RECOVERY_CODE_PROVIDER, state: 'available',
        consumedAt: null, consumedByOperationId: null });
      await db.collection('privilegedFactorRecoveryProofIssuance').doc(recovery.operationId).set({
        schemaVersion: 'P9_RECOVERY_PROOF_ISSUANCE_V1', operationId: recovery.operationId,
        requestFingerprint: recovery.operationId, subjectUid: 'admin-target', action: recovery.action,
        kind: 'recovery-code', verifierUid: RECOVERY_CODE_PROVIDER, proofId, verifiedAt: now,
        expiresAt: now + 100 });
      let failClear = true; const calls = [];
      const authApi = { getUser: async uid => clone(authUsers.get(uid)),
        updateUser: async uid => { calls.push('clear'); if (failClear) { failClear = false; throw new Error('partial'); }
          authUsers.get(uid).multiFactor.enrolledFactors = []; },
        revokeRefreshTokens: async () => calls.push('revoke') };
      const adapter = createPrivilegedFactorRecoveryTransactionAdapter({ db, authApi, now: () => now });
      const request = { operationId: recovery.operationId, subjectUid: 'admin-target', action: recovery.action };
      let left = await adapter.prepare(request);
      const audit = context => ({ schemaVersion: 'P9_FACTOR_RECOVERY_MECHANISM_V1',
        operationId: recovery.operationId, requestFingerprint: recovery.operationId,
        idempotencyKey: recovery.idempotencyKey, subjectUid: 'admin-target', action: recovery.action,
        approverUids: ['admin-1', 'admin-2'], proofKind: 'recovery-code', proofId,
        verifierUid: RECOVERY_CODE_PROVIDER, verifiedAt: now, proofExpiresAt: now + 100 });
      const operationRef = db.collection('privilegedFactorOperations').doc(recovery.operationId);
      const operationRow = (await operationRef.get()).data();
      await operationRef.update({ operation: { ...operationRow.operation, version: 2 } });
      await db.collection('users').doc('admin-target').update({
        factorOperationLock: { operationId: recovery.operationId, version: 2 } });
      await assert.rejects(adapter.claimProof(left, left.proofClaim, audit(left)), /denied/i);
      assert.equal((await db.collection('privilegedFactorRecoveryProofs').doc(proofId).get()).data().state, 'available');
      await operationRef.update({ operation: operationRow.operation });
      await db.collection('users').doc('admin-target').update({
        factorOperationLock: { operationId: recovery.operationId, version: 1 } });
      left = await adapter.prepare(request); const right = await adapter.prepare(request);
      assert.deepEqual((await Promise.all([adapter.claimProof(left, left.proofClaim, audit(left)),
        adapter.claimProof(right, right.proofClaim, audit(right))])).sort(), [false, true]);
      const mechanism = createPrivilegedFactorRecoveryMechanism({ adapter, authApi, now: () => now,
        proofVerifier: { verify: async () => { throw new Error('consumed verifier called'); } } });
      await assert.rejects(mechanism.execute({ request, proof: null }), /denied/i);
      const leasedJob=(await db.collection('privilegedFactorRecoveryResumeJobs').doc(recovery.operationId).get()).data();
      assert.equal(leasedJob.status,'leased');
      assert.deepEqual(await mechanism.execute({ request:{...request,leaseId:leasedJob.leaseId}, proof: null }),
        { status: 'ENROLL_NEW_FACTOR_REQUIRED', duplicate: true });
      assert.equal((await db.collection('privilegedFactorRecoveryProofs').doc(proofId).get()).data().state, 'consumed');
      assert.equal((await db.collection('privilegedFactorOperations').doc(recovery.operationId).get()).data().stage,
        'factor-reset-confirmed');
      assert.equal((await db.collection('privilegedFactorRecoveryResumeJobs').doc(recovery.operationId).get()).data().status,
        'complete');
      await db.collection('users').doc('admin-1').update({ accountState: 'role-change-pending' });
      await assert.rejects(adapter.prepare(request), /denied/i);
      await db.collection('users').doc('admin-1').update({ accountState: 'active' });
      const claimRef = db.collection('privilegedFactorRecoveryClaims').doc(recovery.operationId);
      await claimRef.update({ verifierUid: 'corrupt-verifier' });
      await assert.rejects(adapter.prepare(request), /denied/i);
    } finally {
      if (ownsManifest) { await deleteManifest(manifest); await requireAbsent(manifest); }
      await app.delete();
    }
    console.log('PAL_PACKAGE9_RECOVERY_TRANSACTION_MATRIX_COMPLETE');
  });
