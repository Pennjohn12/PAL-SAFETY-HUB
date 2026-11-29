import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { projectUnlockedLinkedIdentity: project } = require('../functions/linked-identity-pair-projection');
const { decideLinkedProjectAccess } = require('../functions/linked-project-policy');
const { createEmployeeLinkTransactionAdapter } = require('../functions/employee-link-transaction-adapter');
const hash = '0123456789abcdef0123456789abcdef';
const denied = { allowed: false, code: 'LINKED_IDENTITY_PAIR_DENIED' };
function pair() {
  const link = { authUid: 'employee-auth', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
    intakeId: 'intake-1', state: 'active', version: 2, authSnapshotHash: hash, employeeSnapshotHash: hash,
    creatorUid: 'office-1', approvingUid: 'admin-2', lockVersion: 2 };
  const claim = Object.fromEntries(['employeeId', 'authUid', 'creatorUid', 'approvingUid', 'state', 'version', 'lockVersion']
    .map(key => [key, link[key]]));
  return { actorUid: 'employee-auth', linkDocumentId: 'employee-auth', claimDocumentId: 'employee-1', link, claim };
}
function facts(link) {
  return { request: { projectId: 'project-1', action: 'employee-field-form-create', formKey: 'harness-checklist' },
    identityFacts: { auth: { uid: 'employee-auth', email: 'employee@example.invalid', emailVerified: true, disabled: false },
      profile: { uid: 'employee-auth', email: 'employee@example.invalid', accountState: 'active', disabled: false }, link,
      employee: { id: 'employee-1', snapshotHash: hash, matchCount: 1, intakeMatchCount: 1 },
      uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 2 },
    project: { id: 'project-1', active: true, memberUids: ['employee-auth'], foremanUids: [] } };
}
test('exact active completed pair projects a detached frozen minimal link, not an access grant', () => {
  const input = pair(), result = project(input);
  assert.equal(result.allowed, true); assert.equal(result.lockVersion, 2);
  assert.equal(Object.keys(result.link).length, 8); assert.ok(Object.isFrozen(result.link)); assert.ok(Object.isFrozen(result));
  for (const key of ['creatorUid', 'approvingUid', 'lockVersion', 'operationLock']) assert.equal(Object.hasOwn(result.link, key), false);
  input.link.employeeId = 'changed'; assert.equal(result.link.employeeId, 'employee-1');
  const p = pair(); p.link.intakeId = ''; assert.equal(project(p).allowed, true);
});
test('every claim dimension, record/document/actor binding and missing field is checked', () => {
  for (const key of Object.keys(pair().claim)) {
    const p = pair(); p.claim[key] = typeof p.claim[key] === 'number' ? p.claim[key] + 1 : 'other';
    assert.deepEqual(project(p), denied, key);
  }
  for (const key of ['actorUid', 'linkDocumentId', 'claimDocumentId']) {
    const p = pair(); p[key] = 'other'; assert.deepEqual(project(p), denied, key);
  }
  for (const record of ['link', 'claim']) for (const key of Object.keys(pair()[record])) {
    const p = pair(); delete p[record][key]; assert.deepEqual(project(p), denied, record+key);
  }
});
test('pending operation locks cannot be stripped by the projector, even on otherwise active matching pairs', () => {
  for (const value of [{ operationId: 'operation-1', lockVersion: 2 }, null, undefined]) {
    for (const record of ['link', 'claim']) {
      const p = pair(); p[record].operationLock = value; assert.deepEqual(project(p), denied);
    }
  }
  for (const state of ['pending-office-approval', 'revoked', 'unknown']) {
    const p = pair(); p.link.state = p.claim.state = state; assert.deepEqual(project(p), denied);
  }
});
test('malformed IDs, canonical email, snapshots and unsafe versions deny without coercion', () => {
  const cases = { authUid: ['employee-auth\n', '../employee-auth'], employeeId: ['../employee', 'employee-1\u2028'],
    intakeId: [null, '../intake'], authEmailCanonical: ['Employee@example.invalid', ' employee@example.invalid ', 'bad'],
    authSnapshotHash: ['g'.repeat(32), hash+'\n', 7], employeeSnapshotHash: ['', hash+'\u2028'],
    version: [0, -1, 1.5, '2', Number.MAX_SAFE_INTEGER + 1], lockVersion: [0, NaN, Infinity, '2', Number.MAX_SAFE_INTEGER + 1] };
  for (const [key, values] of Object.entries(cases)) for (const value of values) {
    const p = pair(); p.link[key] = value; if (Object.hasOwn(p.claim, key)) p.claim[key] = value;
    assert.deepEqual(project(p), denied, key);
  }
});
test('creator/approver provenance enforces the already accepted two-person/no-self invariant', () => {
  for (const [creator, approver] of [['same', 'same'], ['employee-auth', 'admin-2'], ['office-1', 'employee-auth'],
    ['office-1', null], [null, 'admin-2']]) {
    const p = pair(); p.link.creatorUid = p.claim.creatorUid = creator; p.link.approvingUid = p.claim.approvingUid = approver;
    assert.deepEqual(project(p), denied);
  }
});
test('strict descriptors reject extra, hidden, symbol, prototype and accessor authority without invocation', () => {
  for (const location of ['link', 'claim', 'envelope']) {
    let reads = 0; const p = pair(); const record = location === 'envelope' ? p : p[location];
    const key = location === 'envelope' ? 'actorUid' : 'state';
    Object.defineProperty(record, key, { enumerable: true, get() { reads++; throw new Error('secret path/token/email'); } });
    assert.deepEqual(project(p), denied); assert.equal(reads, 0);
    for (const extra of ['hidden', Symbol('extra')]) {
      const q = pair(); Object.defineProperty(location === 'envelope' ? q : q[location], extra, { value: true });
      assert.deepEqual(project(q), denied);
    }
  }
  const p = pair(); p.link = Object.assign(Object.create({ inherited: true }), p.link); assert.deepEqual(project(p), denied);
});
test('projected identity still requires independent fresh Auth/profile/employee/uniqueness/project policy', () => {
  const result = project(pair()); assert.equal(result.allowed, true);
  assert.equal(decideLinkedProjectAccess(facts(result.link)).allowed, true);
  for (const change of [f => { f.identityFacts.auth.disabled = true; }, f => { f.identityFacts.auth.emailVerified = false; },
    f => { f.identityFacts.profile.accountState = 'pending'; }, f => { f.identityFacts.employee.matchCount = 2; },
    f => { f.identityFacts.uniqueness.known = false; }, f => { f.project.memberUids = []; },
    f => { f.project.id = 'other'; }, f => { f.identityFacts.expectedVersion = 1; }]) {
    const f = facts(result.link); change(f); assert.equal(decideLinkedProjectAccess(f).allowed, false);
  }
});

function adapterFixture() {
  const docs = new Map([
    ['users/office-1', { uid: 'office-1', email: 'office@example.invalid', role: 'office', accountState: 'active', disabled: false }],
    ['users/admin-2', { uid: 'admin-2', email: 'admin@example.invalid', role: 'admin', accountState: 'active', disabled: false }],
    ['users/employee-auth', { uid: 'employee-auth', email: 'employee@example.invalid', role: 'employee', accountState: 'active', disabled: false }],
    ['employees/employee-1', { id: 'employee-1', emailCanonical: 'employee@example.invalid' }],
    ['newHireIntakes/intake-1', { id: 'intake-1', emailCanonical: 'employee@example.invalid' }]
  ]);
  const auth = new Map([['office-1', 'office'], ['admin-2', 'admin'], ['employee-auth', 'employee']]
    .map(([uid, name]) => [uid, { uid, email: name+'@example.invalid', emailVerified: true, disabled: false }]));
  const clone = value => value === undefined ? undefined : structuredClone(value);
  const store = { read: async path => clone(docs.get(path)), transaction: async callback => {
    const draft = new Map([...docs].map(([key, value]) => [key, clone(value)]));
    const result = await callback({ get: async path => clone(draft.get(path)), set: (path, value) => draft.set(path, clone(value)),
      create: (path, value) => { assert.equal(draft.has(path), false); draft.set(path, clone(value)); },
      countMatches: async (collection, field, value, limit) => {
        assert.equal(limit, 2); return [...draft].filter(([path, data]) => path.startsWith(collection+'/') && data[field] === value).slice(0, limit).length;
      } });
    docs.clear(); for (const [key, value] of draft) docs.set(key, value); return result;
  } };
  const adapter = createEmployeeLinkTransactionAdapter({ store, authApi: { getUser: async uid => clone(auth.get(uid)) },
    snapshotAuth: () => hash, snapshotEmployee: () => hash, timestamp: () => 'SYNTHETIC' });
  const read = () => ({ actorUid: 'employee-auth', linkDocumentId: 'employee-auth', claimDocumentId: 'employee-1',
    link: clone(docs.get('employeeIdentityLinks/employee-auth')), claim: clone(docs.get('employeeIdentityClaims/employee-1')) });
  return { adapter, read };
}
function transition(action, version) {
  return { actor: { uid: action === 'create-pending' ? 'office-1' : 'admin-2' },
    target: { authUid: 'employee-auth', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
      intakeId: 'intake-1', authSnapshotHash: hash, employeeSnapshotHash: hash }, action, current: null,
    expectedCurrentVersion: version-1, nextVersion: version, uniquenessKnown: true,
    activeLinksForAuth: action === 'revoke' ? 1 : 0, activeLinksForEmployee: action === 'revoke' ? 1 : 0,
    reason: 'Synthetic reviewed identity', correlationId: 'correlation-'+version+'-test', idempotencyKey: 'idempotency-'+action+'-'+version };
}
test('actual link adapter records deny while pending, project only after approval finish, and deny immediately on revoke prepare', async () => {
  const f = adapterFixture();
  const created = await f.adapter.prepare(transition('create-pending', 1)); assert.deepEqual(project(f.read()), denied);
  await f.adapter.finish(created.operationId); assert.deepEqual(project(f.read()), denied);
  const approved = await f.adapter.prepare(transition('approve', 2)); assert.deepEqual(project(f.read()), denied);
  await f.adapter.finish(approved.operationId); const result = project(f.read()); assert.equal(result.allowed, true);
  assert.equal(result.link.version, 2); assert.equal(result.lockVersion, 2);
  const revoked = await f.adapter.prepare(transition('revoke', 3)); assert.deepEqual(project(f.read()), denied);
  await f.adapter.finish(revoked.operationId); assert.deepEqual(project(f.read()), denied);
});
test('projector remains unwired and performs no reads, count queries or writes of its own', () => {
  for (const name of ['functions/index.js', 'functions-employee-link/index.js']) assert.doesNotMatch(
    fs.readFileSync(new URL('../'+name, import.meta.url), 'utf8'), /linked-identity-pair-projection|projectUnlockedLinkedIdentity/);
  assert.doesNotMatch(fs.readFileSync(new URL('../functions/linked-identity-pair-projection.js', import.meta.url), 'utf8'),
    /require\(['"](?:node:)?(?:firebase|https?|child_process)|fetch\(|\.get\(|\.set\(|\.create\(|countMatches|console\./);
});
