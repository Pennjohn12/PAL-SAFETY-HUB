import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { createLinkedFieldFirestoreAuthorization: create } = require('../functions/linked-field-firestore-authorization');
const hash = '0123456789abcdef0123456789abcdef';
const denied = { allowed: false, code: 'LINKED_FIELD_TRANSACTION_DENIED' };
const body = () => ({ projectId: 'project-1', formType: 'harness-checklist', boundedFormPayload: { manufacturer_name: 'Synthetic' },
  correlationId: 'correlation-123', idempotencyKey: 'idempotency-123' });
function fixture() {
  const link = { authUid: 'auth-1', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
    intakeId: 'intake-1', state: 'active', version: 2, authSnapshotHash: hash, employeeSnapshotHash: hash,
    creatorUid: 'office-1', approvingUid: 'admin-2', lockVersion: 2 };
  const claim = Object.fromEntries(['employeeId', 'authUid', 'creatorUid', 'approvingUid', 'state', 'version', 'lockVersion'].map(key => [key, link[key]]));
  const docs = new Map([['users/auth-1', { uid: 'auth-1', email: 'employee@example.invalid', accountState: 'active', disabled: false }],
    ['employeeIdentityLinks/auth-1', link], ['employeeIdentityClaims/employee-1', claim],
    ['employees/employee-1', { id: 'employee-1', emailCanonical: 'employee@example.invalid' }],
    ['newHireIntakes/intake-1', { id: 'intake-1', emailCanonical: 'employee@example.invalid' }],
    ['projects/project-1', { active: true, memberUids: ['auth-1'], foremanUids: [] }]]);
  const calls = [], auth = { uid: 'auth-1', email: 'employee@example.invalid', emailVerified: true, disabled: false };
  const options = { db: { doc: path => { calls.push(['doc', path]); return { kind: 'document', path }; },
    collection: collection => ({ where: (field, operator, value) => ({ limit: cap => {
      calls.push(['query', collection, field, operator, value, cap]); return { kind: 'query', collection, field, operator, value, cap };
    } }) }) }, authApi: { getUser: async uid => { calls.push(['auth', uid]); return structuredClone(auth); } },
    snapshotAuth: () => hash, snapshotEmployee: () => hash,
    normalizeProject: (row, id) => ({ id, active: row.active, memberUids: row.memberUids, foremanUids: row.foremanUids }) };
  function transaction(label, snapshot = docs) { return { get: async ref => {
    calls.push(['get', label, ref.kind]);
    if (ref.kind === 'document') return { exists: snapshot.has(ref.path), data: () => structuredClone(snapshot.get(ref.path)) };
    assert.equal(ref.operator, '=='); assert.equal(ref.cap, 2);
    return { size: [...snapshot].filter(([path, row]) => path.startsWith(ref.collection+'/') && row[ref.field] === ref.value).slice(0, ref.cap).length };
  } }; }
  return { docs, calls, auth, options, transaction, binding: () => create(options) };
}
test('actual new binding feeds exact six document refs and four capped equality query refs to the supplied transaction only', async () => {
  const f = fixture(), result = await f.binding().authorizeInTransaction(f.transaction('only'), body(), 'auth-1');
  assert.equal(result.allowed, true); assert.equal(result.binding.authUid, 'auth-1'); assert.equal(result.binding.projectId, 'project-1');
  assert.equal(f.calls.filter(c => c[0] === 'doc').length, 6); assert.equal(f.calls.filter(c => c[0] === 'query').length, 4);
  assert.equal(f.calls.filter(c => c[0] === 'get').length, 10);
  assert.ok(f.calls.filter(c => c[0] === 'get').every(c => c[1] === 'only'));
  assert.ok(f.calls.filter(c => c[0] === 'query').every(c => c[3] === '==' && c[5] === 2));
  assert.match(result.requestFingerprint, /^[a-f0-9]{64}$/); assert.ok(Object.isFrozen(result.request));
});
test('invalid body/actor never reaches Auth, document, or query APIs', async () => {
  const f = fixture(), binding = f.binding(), tx = f.transaction('none');
  for (const [data, actor] of [[{}, 'auth-1'], [{ ...body(), actorUid: 'admin' }, 'auth-1'], [body(), 'auth-1\n'],
    [{ ...body(), projectId: '../project' }, 'auth-1'], [{ ...body(), boundedFormPayload: { role: 'admin' } }, 'auth-1']]) {
    assert.deepEqual(await binding.authorizeInTransaction(tx, data, actor), denied);
  }
  assert.equal(f.calls.length, 0);
});
test('absent transaction/dependencies and malformed document/query snapshots deny without arbitrary provider text', async () => {
  for (const tx of [undefined, {}, { get: async () => null }, { get: async () => ({ exists: 'true' }) },
    { get: async () => { throw new Error('secret token/email/path'); } }]) {
    const f = fixture(); assert.deepEqual(await f.binding().authorizeInTransaction(tx, body(), 'auth-1'), denied);
  }
  for (const key of ['db', 'authApi', 'snapshotAuth', 'snapshotEmployee', 'normalizeProject']) {
    const f = fixture(); delete f.options[key]; assert.deepEqual(await f.binding().authorizeInTransaction(f.transaction('missing'), body(), 'auth-1'), denied);
  }
  for (const size of [undefined, '1', -1, 3, null]) {
    const f = fixture(), original = f.transaction('bad-query');
    const tx = { get: ref => ref.kind === 'query' ? Promise.resolve({ size }) : original.get(ref) };
    assert.deepEqual(await f.binding().authorizeInTransaction(tx, body(), 'auth-1'), denied);
  }
});
test('missing exact record and duplicate predicate result deny with no out-of-transaction fallback', async () => {
  for (const path of ['users/auth-1', 'employeeIdentityLinks/auth-1', 'employeeIdentityClaims/employee-1',
    'employees/employee-1', 'newHireIntakes/intake-1', 'projects/project-1']) {
    const f = fixture(); f.docs.delete(path);
    assert.deepEqual(await f.binding().authorizeInTransaction(f.transaction('missing'), body(), 'auth-1'), denied);
  }
  const f = fixture(); f.docs.set('employees/other', { id: 'other', emailCanonical: 'employee@example.invalid' });
  assert.deepEqual(await f.binding().authorizeInTransaction(f.transaction('duplicate'), body(), 'auth-1'), denied);
});
test('a retried transaction must re-read live Auth and current membership instead of reusing the earlier allow', async () => {
  const f = fixture(), binding = f.binding();
  const before = new Map([...f.docs].map(([key, value]) => [key, structuredClone(value)]));
  const first = await binding.authorizeInTransaction(f.transaction('attempt-1', before), body(), 'auth-1');
  assert.equal(first.allowed, true);
  // Mock an aborted commit and a retry on a new snapshot; this is not Firestore
  // predicate-conflict evidence or a completed write/atomicity test.
  f.docs.get('projects/project-1').memberUids = [];
  const second = await binding.authorizeInTransaction(f.transaction('attempt-2'), body(), 'auth-1');
  assert.deepEqual(second, denied); assert.equal(f.calls.filter(c => c[0] === 'auth').length, 2);
  assert.ok(f.calls.some(c => c[0] === 'get' && c[1] === 'attempt-2'));
});
test('between-attempt account disable, pair lock, and employee snapshot drift deny', async () => {
  for (const mutate of [f => { f.auth.disabled = true; }, f => { f.docs.get('employeeIdentityLinks/auth-1').operationLock = { operationId: 'pending', lockVersion: 3 }; },
    f => { f.options.snapshotEmployee = () => 'b'.repeat(32); }]) {
    const f = fixture(); assert.equal((await f.binding().authorizeInTransaction(f.transaction('before'), body(), 'auth-1')).allowed, true);
    mutate(f); assert.deepEqual(await f.binding().authorizeInTransaction(f.transaction('after'), body(), 'auth-1'), denied);
  }
});
test('binding remains unwired, never starts transactions/writes and exposes no default SDK or broad reads', () => {
  const f = fixture(); assert.deepEqual(Object.keys(f.binding()), ['authorizeInTransaction']); assert.ok(Object.isFrozen(f.binding()));
  const source = fs.readFileSync(new URL('../functions/linked-field-firestore-authorization.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /\.runTransaction\(|\.set\(|\.create\(|\.update\(|\.delete\(|\.add\(|fetch\(|console\./);
  assert.match(source, /transaction\.get\(db\.doc\(path\)\)/); assert.match(source, /\.where\(field, '==', value\)\.limit\(2\)/);
  for (const name of ['functions/index.js', 'functions-employee-link/index.js']) assert.doesNotMatch(
    fs.readFileSync(new URL('../'+name, import.meta.url), 'utf8'), /linked-field-firestore-authorization|createLinkedFieldFirestoreAuthorization/);
});
