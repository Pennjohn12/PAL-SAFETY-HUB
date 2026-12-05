import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { createEmployeeLinkTransactionAdapter } = require('../functions/employee-link-transaction-adapter.js');
const { createDifferentApproverProvider } = require('../functions-employee-link/different-approver-provider.js');
const hash = '0123456789abcdef0123456789abcdef';
const clone = value => value == null ? value : structuredClone(value);

function fixture() {
  const docs = new Map([
    ['users/office-1', { uid: 'office-1', email: 'office@example.com', role: 'office', accountState: 'active', disabled: false }],
    ['users/admin-2', { uid: 'admin-2', email: 'admin2@example.com', role: 'admin', accountState: 'active', disabled: false }],
    ['users/auth-1', { uid: 'auth-1', email: 'employee@example.com', role: 'employee', accountState: 'active', disabled: false }],
    ['employees/employee-1', { id: 'employee-1', emailCanonical: 'employee@example.com', snapshot: hash }],
    ['newHireIntakes/intake-1', { id: 'intake-1', emailCanonical: 'employee@example.com' }]
  ]);
  const auth = new Map([
    ['office-1', { uid: 'office-1', email: 'office@example.com', emailVerified: true, disabled: false, snapshot: hash }],
    ['admin-2', { uid: 'admin-2', email: 'admin2@example.com', emailVerified: true, disabled: false, snapshot: hash }],
    ['auth-1', { uid: 'auth-1', email: 'employee@example.com', emailVerified: true, disabled: false, snapshot: hash }]
  ]);
  let failCommit = false;
  const store = {
    read: async p => clone(docs.get(p)),
    transaction: async callback => {
      const draft = new Map([...docs].map(([k, v]) => [k, clone(v)]));
      const tx = { get: async p => clone(draft.get(p)), set: (p, v) => draft.set(p, clone(v)),
        countMatches: async (collection, field, value, limit) => [...draft.entries()]
          .filter(([p, d]) => p.startsWith(`${collection}/`) && d[field] === value).slice(0, limit).length,
        create: (p, v) => { if (draft.has(p)) throw new Error('CREATE_CONFLICT'); draft.set(p, clone(v)); } };
      const result = await callback(tx);
      if (failCommit) { failCommit = false; throw new Error('ATOMIC_COMMIT_FAILED'); }
      docs.clear(); for (const [k, v] of draft) docs.set(k, v);
      return result;
    }
  };
  const adapter = createEmployeeLinkTransactionAdapter({ store, authApi: { getUser: async uid => clone(auth.get(uid)) },
    snapshotAuth: row => row?.snapshot || '', snapshotEmployee: row => row?.snapshot || '', timestamp: () => 'T' });
  return { docs, auth, adapter, failNextCommit: () => { failCommit = true; } };
}

function request(action = 'create-pending', version = 1) {
  return { actor: { uid: action === 'create-pending' ? 'office-1' : 'admin-2' }, target: { authUid: 'auth-1', authEmailCanonical: 'employee@example.com',
    employeeId: 'employee-1', intakeId: 'intake-1', authSnapshotHash: hash, employeeSnapshotHash: hash },
  action, current: null, expectedCurrentVersion: version - 1, nextVersion: version, uniquenessKnown: true,
  activeLinksForAuth: action === 'revoke' ? 1 : 0, activeLinksForEmployee: action === 'revoke' ? 1 : 0,
  reason: 'Office reviewed exact identity', correlationId: `PAL_LINK_CORRELATION_${version}`,
  idempotencyKey: `PAL_LINK_OPERATION_${action}_${version}` };
}

test('actual adapter prepares denied state and atomically completes create then approve', async () => {
  const f = fixture();
  const created = await f.adapter.prepare(request());
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').state, 'pending-office-approval');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').creatorUid, 'office-1');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').approvingUid, null);
  assert.equal(f.docs.has(`employeeIdentityAudit/${created.operationId}`), false);
  assert.deepEqual(await f.adapter.finish(created.operationId), { code: 'COMPLETED', state: 'pending-office-approval', version: 1 });
  const approved = await f.adapter.prepare(request('approve', 2));
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').state, 'pending-office-approval');
  assert.deepEqual(await f.adapter.finish(approved.operationId), { code: 'COMPLETED', state: 'active', version: 2 });
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').creatorUid, 'office-1');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').approvingUid, 'admin-2');
  assert.equal(f.docs.get('employeeIdentityClaims/employee-1').creatorUid, 'office-1');
  assert.equal(f.docs.get('employeeIdentityClaims/employee-1').state, 'active');
  assert.equal(f.docs.get(`employeeIdentityOperations/${approved.operationId}`).status, 'completed');
  assert.equal(f.docs.has(`employeeIdentityAudit/${approved.operationId}`), true);
});

test('transaction rederivation denies mutation after the different-approver early guard', async () => {
  const f = fixture();
  const created = await f.adapter.prepare(request()); await f.adapter.finish(created.operationId);
  const requireDifferentApprover = createDifferentApproverProvider({
    readLink: async uid => clone(f.docs.get(`employeeIdentityLinks/${uid}`))
  });
  await requireDifferentApprover({ auth: { uid: 'admin-2' }, data: { targetAuthUid: 'auth-1',
    idempotencyKey: request('approve', 2).idempotencyKey } }, 'direct-approve');
  f.docs.get('employeeIdentityClaims/employee-1').creatorUid = 'mutated-after-guard';
  const operationCount = [...f.docs.keys()].filter(path => path.startsWith('employeeIdentityOperations/')).length;
  await assert.rejects(f.adapter.prepare(request('approve', 2)), /UNLOCKED_IDENTITY_PAIR_MISMATCH/);
  assert.equal([...f.docs.keys()].filter(path => path.startsWith('employeeIdentityOperations/')).length, operationCount);
});

test('prepare-only crash remains denied and exact pending retry reuses operation', async () => {
  const f = fixture();
  const first = await f.adapter.prepare(request());
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').state, 'pending-office-approval');
  const retry = await f.adapter.prepare(request());
  assert.equal(retry.operationId, first.operationId);
  assert.equal(retry.replay, 'RESUME_EXACT_PENDING');
  await assert.rejects(f.adapter.prepare({ ...request(), idempotencyKey: 'PAL_LINK_DIFFERENT_KEY' }), /CREATE_REQUIRES_ABSENT_IDENTITY_PAIR/);
});

test('finalization fails closed on live Auth, actor, employee, intake, or lock drift', async () => {
  for (const mutate of [
    f => { f.auth.get('office-1').disabled = true; },
    f => { f.docs.get('users/office-1').uid = 'wrong-office'; },
    f => { f.docs.get('users/office-1').email = 'wrong@example.com'; },
    f => { f.auth.get('auth-1').email = 'changed@example.com'; },
    f => { f.docs.get('employees/employee-1').snapshot = 'abcdef0123456789abcdef0123456789'; },
    f => { f.docs.delete('newHireIntakes/intake-1'); },
    f => { f.docs.get('employeeIdentityLinks/auth-1').operationLock.lockVersion += 1; }
  ]) {
    const f = fixture(); const pending = await f.adapter.prepare(request()); mutate(f);
    await assert.rejects(f.adapter.finish(pending.operationId));
    assert.equal(f.docs.get(`employeeIdentityOperations/${pending.operationId}`).status, 'pending');
    assert.equal(f.docs.has(`employeeIdentityAudit/${pending.operationId}`), false);
  }
});

test('live Auth email exclusively drives bounded ambiguity and selected evidence email must match', async () => {
  const f = fixture();
  const rawMismatch = request(); rawMismatch.target.authEmailCanonical = 'attacker@example.com';
  await f.adapter.prepare(rawMismatch);
  const selectedMismatch = fixture(); selectedMismatch.docs.get('employees/employee-1').emailCanonical = 'other@example.com';
  await assert.rejects(selectedMismatch.adapter.prepare(request()), /SELECTED_EVIDENCE_EMAIL_MISMATCH/);
  const intakeMismatch = fixture(); intakeMismatch.docs.get('newHireIntakes/intake-1').emailCanonical = 'other@example.com';
  await assert.rejects(intakeMismatch.adapter.prepare(request()), /SELECTED_EVIDENCE_EMAIL_MISMATCH/);
});

test('transaction-consistent duplicate insertion denies prepare and duplicate insertion before finish denies activation', async () => {
  const before = fixture();
  before.docs.set('employees/duplicate', { id: 'duplicate', emailCanonical: 'employee@example.com', snapshot: hash });
  await assert.rejects(before.adapter.prepare(request()), /EMPLOYEE_EVIDENCE_MISMATCH/);
  const after = fixture(); const pending = await after.adapter.prepare(request());
  after.docs.set('newHireIntakes/duplicate', { id: 'duplicate', emailCanonical: 'employee@example.com' });
  await assert.rejects(after.adapter.finish(pending.operationId), /FINAL_EVIDENCE_MISMATCH/);
});

test('same-key resume requires exact live link and inverse-claim locks and pending package', async () => {
  for (const mutate of [
    f => { delete f.docs.get('employeeIdentityLinks/auth-1').operationLock; },
    f => { delete f.docs.get('employeeIdentityClaims/employee-1').operationLock; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').operationLock.lockVersion += 1; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').state = 'active'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').authSnapshotHash = 'abcdef0123456789abcdef0123456789'; }
  ]) {
    const f = fixture(); await f.adapter.prepare(request()); mutate(f);
    await assert.rejects(f.adapter.prepare(request()), /PENDING_RESUME_STATE_MISMATCH/);
  }
});

test('atomic commit failure writes neither final state nor audit and exact retry recovers', async () => {
  const f = fixture(); const pending = await f.adapter.prepare(request()); f.failNextCommit();
  await assert.rejects(f.adapter.finish(pending.operationId), /ATOMIC_COMMIT_FAILED/);
  assert.equal(f.docs.get(`employeeIdentityOperations/${pending.operationId}`).status, 'pending');
  assert.equal(f.docs.has(`employeeIdentityAudit/${pending.operationId}`), false);
  assert.equal((await f.adapter.finish(pending.operationId)).code, 'COMPLETED');
});

test('actual adapter atomically revokes and separately reviewed relink restores the same identity', async () => {
  const f = fixture();
  const created = await f.adapter.prepare(request()); await f.adapter.finish(created.operationId);
  const approved = await f.adapter.prepare(request('approve', 2)); await f.adapter.finish(approved.operationId);
  const revoked = await f.adapter.prepare(request('revoke', 3));
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').creatorUid, 'office-1');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').approvingUid, 'admin-2');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').state, 'revoked');
  assert.equal((await f.adapter.finish(revoked.operationId)).state, 'revoked');
  const relinked = await f.adapter.prepare(request('relink', 4));
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').state, 'pending-office-approval');
  assert.equal((await f.adapter.finish(relinked.operationId)).state, 'active');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').creatorUid, 'office-1');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').approvingUid, 'admin-2');
});

test('deterministic inverse claim blocks another target and target lock blocks a second Admin key', async () => {
  const f = fixture();
  f.auth.set('office-2', { uid: 'office-2', email: 'office2@example.com', emailVerified: true, disabled: false, snapshot: hash });
  f.docs.set('users/office-2', { uid: 'office-2', email: 'office2@example.com', role: 'admin', accountState: 'active', disabled: false });
  await f.adapter.prepare(request());
  const secondAdmin = structuredClone(request());
  secondAdmin.actor.uid = 'office-2'; secondAdmin.idempotencyKey = 'PAL_LINK_SECOND_ADMIN';
  await assert.rejects(f.adapter.prepare(secondAdmin), /CREATE_REQUIRES_ABSENT_IDENTITY_PAIR/);

  const other = fixture();
  other.docs.set('employeeIdentityClaims/employee-1', { employeeId: 'employee-1', authUid: 'some-other-user',
    state: 'active', version: 1, lockVersion: 1 });
  await assert.rejects(other.adapter.prepare(request()), /CREATE_REQUIRES_ABSENT_IDENTITY_PAIR/);
});

test('two approving Admins cannot race the exact pending link', async () => {
  const f = fixture();
  f.auth.set('admin-3', { uid: 'admin-3', email: 'admin3@example.com', emailVerified: true, disabled: false, snapshot: hash });
  f.docs.set('users/admin-3', { uid: 'admin-3', email: 'admin3@example.com', role: 'admin', accountState: 'active', disabled: false });
  const created = await f.adapter.prepare(request()); await f.adapter.finish(created.operationId);
  await f.adapter.prepare(request('approve', 2));
  const competing = request('approve', 2);
  competing.actor.uid = 'admin-3'; competing.idempotencyKey = 'PAL_LINK_COMPETING_APPROVAL';
  await assert.rejects(f.adapter.prepare(competing), /UNLOCKED_IDENTITY_PAIR_MISMATCH/);
});

test('legacy pending link without creator provenance cannot transition', async () => {
  const f = fixture(); const created = await f.adapter.prepare(request()); await f.adapter.finish(created.operationId);
  for (const record of [f.docs.get('employeeIdentityLinks/auth-1'), f.docs.get('employeeIdentityClaims/employee-1')]) {
    delete record.creatorUid; delete record.approvingUid;
  }
  await assert.rejects(f.adapter.prepare(request('approve', 2)), /UNLOCKED_IDENTITY_PAIR_MISMATCH/);
});

test('new transitions require one exact coherent unlocked link and inverse claim pair', async () => {
  const mutations = [
    f => f.docs.delete('employeeIdentityLinks/auth-1'),
    f => f.docs.delete('employeeIdentityClaims/employee-1'),
    f => { f.docs.get('employeeIdentityLinks/auth-1').extra = true; },
    f => { delete f.docs.get('employeeIdentityClaims/employee-1').creatorUid; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').lockVersion = '1'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').lockVersion = 0; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').lockVersion = -1; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').authUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').employeeId = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').state = 'active'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').version += 1; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').creatorUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').approvingUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').lockVersion += 1; }
  ];
  for (const mutate of mutations) {
    const f = fixture(); const created = await f.adapter.prepare(request()); await f.adapter.finish(created.operationId);
    const operationCount = [...f.docs.keys()].filter(path => path.startsWith('employeeIdentityOperations/')).length;
    const auditCount = [...f.docs.keys()].filter(path => path.startsWith('employeeIdentityAudit/')).length;
    mutate(f);
    await assert.rejects(f.adapter.prepare(request('approve', 2)), /UNLOCKED_IDENTITY_PAIR_MISMATCH/);
    assert.equal([...f.docs.keys()].filter(path => path.startsWith('employeeIdentityOperations/')).length, operationCount);
    assert.equal([...f.docs.keys()].filter(path => path.startsWith('employeeIdentityAudit/')).length, auditCount);
  }
});

test('create pending refuses orphan or preexisting identity records without writing an operation', async () => {
  for (const seed of [
    f => f.docs.set('employeeIdentityLinks/auth-1', { unexpected: true }),
    f => f.docs.set('employeeIdentityClaims/employee-1', { unexpected: true })
  ]) {
    const f = fixture(); seed(f);
    await assert.rejects(f.adapter.prepare(request()), /CREATE_REQUIRES_ABSENT_IDENTITY_PAIR/);
    assert.equal([...f.docs.keys()].some(path => path.startsWith('employeeIdentityOperations/')), false);
  }
});

test('audit collision aborts finish atomically with provenance and pending state intact', async () => {
  const f = fixture(); const pending = await f.adapter.prepare(request());
  f.docs.set(`employeeIdentityAudit/${pending.operationId}`, { unexpected: true });
  await assert.rejects(f.adapter.finish(pending.operationId), /CREATE_CONFLICT/);
  assert.equal(f.docs.get(`employeeIdentityOperations/${pending.operationId}`).status, 'pending');
  assert.equal(f.docs.get('employeeIdentityLinks/auth-1').creatorUid, 'office-1');
});

test('completed duplicate returns stored bounded result and conflicting replay denies', async () => {
  const f = fixture(); const pending = await f.adapter.prepare(request()); await f.adapter.finish(pending.operationId);
  const replay = await f.adapter.prepare(request());
  assert.equal(replay.replay, 'REPLAY_COMPLETED');
  await assert.rejects(f.adapter.prepare({ ...request(), reason: 'A different reviewed identity reason' }), /IDEMPOTENCY_MISMATCH/);
});

test('finish rejects every mutated pending link, claim, or operation field even with the lock preserved', async () => {
  for (const mutate of [
    f => { f.docs.get('employeeIdentityLinks/auth-1').state = 'active'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').version = 9; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').authUid = 'other'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').employeeId = 'other'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').authSnapshotHash = 'abcdef0123456789abcdef0123456789'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').creatorUid = 'other'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').approvingUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').state = 'active'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').version = 9; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').authUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').employeeId = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').creatorUid = 'other'; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').approvingUid = 'other'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).action = 'approve'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).targetUid = 'other'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).pendingLink.version = 9; }
    ,(f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).creatorUid = 'other'; }
    ,(f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).approvingUid = 'other'; }
  ]) {
    const f = fixture(); const pending = await f.adapter.prepare(request()); mutate(f, pending.operationId);
    await assert.rejects(f.adapter.finish(pending.operationId));
  }
});

test('completed replay rejects missing/corrupt audit, result, fingerprint, identity, and extra fields', async () => {
  for (const mutate of [
    (f, id) => f.docs.delete(`employeeIdentityAudit/${id}`),
    (f, id) => { f.docs.get(`employeeIdentityAudit/${id}`).policyFingerprint = '0'.repeat(64); },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).result.code = 'OTHER'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).policyFingerprint = 'bad'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).operationId = 'other'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).actorUid = 'other'; },
    (f, id) => { f.docs.get(`employeeIdentityOperations/${id}`).unexpected = true; }
  ]) {
    const f = fixture(); const pending = await f.adapter.prepare(request()); await f.adapter.finish(pending.operationId);
    mutate(f, pending.operationId); await assert.rejects(f.adapter.finish(pending.operationId));
  }
});

test('misbound Auth adapter UID fails at prepare and finish', async () => {
  const first = fixture(); first.auth.get('auth-1').uid = 'wrong';
  await assert.rejects(first.adapter.prepare(request()), /AUTH_LOOKUP_IDENTITY_MISMATCH/);
  const second = fixture(); const pending = await second.adapter.prepare(request()); second.auth.get('office-1').uid = 'wrong';
  await assert.rejects(second.adapter.finish(pending.operationId), /AUTH_LOOKUP_IDENTITY_MISMATCH/);
});

test('stored normalized request, nested schemas, audit fields, and preread identifiers are exact', async () => {
  const corruptions = [
    (f,id) => { f.docs.get(`employeeIdentityOperations/${id}`).normalizedRequest.extra = true; },
    (f,id) => { f.docs.get(`employeeIdentityOperations/${id}`).normalizedRequest.target.authEmailCanonical = 'EMPLOYEE@EXAMPLE.COM'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').operationLock.extra = true; },
    f => { delete f.docs.get('employeeIdentityClaims/employee-1').version; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').operationLock.extra = true; }
  ];
  for (const mutate of corruptions) {
    const f=fixture(); const p=await f.adapter.prepare(request()); mutate(f,p.operationId);
    await assert.rejects(f.adapter.finish(p.operationId));
  }
  for (const field of ['policyVersion','actor','target','employee','oldState','newState','oldVersion','newVersion']) {
    const f=fixture(); const p=await f.adapter.prepare(request()); await f.adapter.finish(p.operationId);
    f.docs.get(`employeeIdentityAudit/${p.operationId}`)[field] = field.includes('Version') ? 99 : 'wrong';
    await assert.rejects(f.adapter.finish(p.operationId), /COMPLETED_REPLAY_EVIDENCE_MISMATCH/);
  }
  const malformed=fixture(); const p=await malformed.adapter.prepare(request());
  malformed.docs.get(`employeeIdentityOperations/${p.operationId}`).pendingLink = null;
  await assert.rejects(malformed.adapter.finish(p.operationId), /OPERATION_PREREAD_SCHEMA_MISMATCH/);
});

test('canonical request defeats coherent operation, link, and claim package mutation', async () => {
  for (const [field, value] of [['authUid','other'],['authEmailCanonical','other@example.com'],
    ['employeeId','other'],['intakeId','other'],['authSnapshotHash','abcdef0123456789abcdef0123456789'],
    ['employeeSnapshotHash','abcdef0123456789abcdef0123456789'],['creatorUid','other'],
    ['approvingUid','other'],['state','active'],['version',9]]) {
    const f=fixture(); const p=await f.adapter.prepare(request());
    const op=f.docs.get(`employeeIdentityOperations/${p.operationId}`);
    op.pendingLink[field]=value; f.docs.get('employeeIdentityLinks/auth-1')[field]=value;
    const claim=f.docs.get('employeeIdentityClaims/employee-1');
    if (field in claim) claim[field]=value;
    await assert.rejects(f.adapter.finish(p.operationId));
  }
  for (const field of ['reason','correlationId']) {
    const f=fixture(); const p=await f.adapter.prepare(request());
    f.docs.get(`employeeIdentityOperations/${p.operationId}`)[field]='different-but-bounded';
    await assert.rejects(f.adapter.finish(p.operationId), /OPERATION_REQUEST_BINDING_MISMATCH/);
  }
});

test('adapter remains unwired and uses exact bounded collections without broad scans', () => {
  const adapter = fs.readFileSync(new URL('../functions/employee-link-transaction-adapter.js', import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.equal(index.includes('employee-link-transaction-adapter'), false);
  for (const name of ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit']) {
    assert.ok(adapter.includes(name));
  }
  assert.doesNotMatch(adapter, /\.list\(|\.limit\((?!2)|orderBy\(|newest|memberEmails|foremanEmails/);
  assert.match(adapter, /tx\.countMatches\([^\n]+, 2\)/);
});
