import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { createLinkedFieldFactsReader } = require('../functions/linked-field-facts-reader');
const { createLinkedFieldAuthorization } = require('../functions/linked-field-authorization');
const { normalizeFieldFormPayload } = require('../functions/linked-field-form-payload');
const { decideLinkedProjectAccess } = require('../functions/linked-project-policy');
const hash = '0123456789abcdef0123456789abcdef';
const selector = () => ({ actorUid: 'auth-1', projectId: 'project-1', formType: 'harness-checklist' });
const clone = value => value === undefined ? null : structuredClone(value);
function fixture() {
  const link = { authUid: 'auth-1', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
    intakeId: 'intake-1', state: 'active', version: 2, authSnapshotHash: hash, employeeSnapshotHash: hash,
    creatorUid: 'office-1', approvingUid: 'admin-2', lockVersion: 2 };
  const claim = Object.fromEntries(['employeeId', 'authUid', 'creatorUid', 'approvingUid', 'state', 'version', 'lockVersion'].map(key => [key, link[key]]));
  const docs = new Map([['users/auth-1', { uid: 'auth-1', email: 'employee@example.invalid', accountState: 'active', disabled: false, role: 'employee' }],
    ['employeeIdentityLinks/auth-1', link], ['employeeIdentityClaims/employee-1', claim],
    ['employees/employee-1', { id: 'employee-1', emailCanonical: 'employee@example.invalid' }],
    ['newHireIntakes/intake-1', { id: 'intake-1', emailCanonical: 'employee@example.invalid' }],
    ['projects/project-1', { active: true, memberUids: ['auth-1'], foremanUids: [] }]]);
  const auth = { uid: 'auth-1', email: 'employee@example.invalid', emailVerified: true, disabled: false };
  const calls = [];
  const dependencies = { tx: {
    get: async path => { calls.push(['get', path]); return clone(docs.get(path)); },
    countMatches: async (collection, field, value, cap) => {
      calls.push(['count', collection, field, value, cap]); assert.equal(cap, 2);
      return [...docs].filter(([path, row]) => path.startsWith(collection+'/') && row[field] === value).slice(0, cap).length;
    } }, authApi: { getUser: async uid => { calls.push(['auth', uid]); return clone(auth); } },
    snapshotAuth: () => hash, snapshotEmployee: () => hash,
    normalizeProject: (data, id) => ({ id, active: data.active, memberUids: data.memberUids, foremanUids: data.foremanUids }) };
  return { docs, auth, calls, dependencies, reader: () => createLinkedFieldFactsReader(dependencies) };
}
async function denied(f) { await assert.rejects(f.reader()(selector()), { message: 'LINKED_FIELD_FACTS_DENIED' }); }
test('reader exact-reads current pair/profile/employee/intake/project and transaction counts capped at2', async () => {
  const f = fixture(), result = await f.reader()(selector());
  assert.equal(decideLinkedProjectAccess(result).allowed, true);
  assert.deepEqual(f.calls.filter(c => c[0] === 'get').map(c => c[1]).sort(), ['users/auth-1', 'employeeIdentityLinks/auth-1',
    'employeeIdentityClaims/employee-1', 'employees/employee-1', 'newHireIntakes/intake-1', 'projects/project-1'].sort());
  assert.deepEqual(f.calls.filter(c => c[0] === 'auth'), [['auth', 'auth-1']]);
  assert.deepEqual(f.calls.filter(c => c[0] === 'count').map(c => [c[1], c[2], c[4]]), [
    ['employees', 'emailCanonical', 2], ['newHireIntakes', 'emailCanonical', 2],
    ['employeeIdentityLinks', 'authUid', 2], ['employeeIdentityLinks', 'employeeId', 2]]);
  assert.ok(Object.isFrozen(result.identityFacts.link)); assert.ok(Object.isFrozen(result.project.memberUids));
  f.docs.get('projects/project-1').memberUids.push('other'); assert.deepEqual(result.project.memberUids, ['auth-1']);
});
test('no-intake provenance skips only exact optional intake read/count and still checks both link indexes', async () => {
  const f = fixture(); f.docs.get('employeeIdentityLinks/auth-1').intakeId = '';
  const result = await f.reader()(selector()); assert.equal(result.identityFacts.employee.intakeMatchCount, 0);
  assert.equal(f.calls.some(c => c[1] === 'newHireIntakes' || String(c[1]).startsWith('newHireIntakes/')), false);
  assert.equal(f.calls.filter(c => c[0] === 'count').length, 3);
});
test('malformed selectors and missing dependencies deny before any Auth/document/query call', async () => {
  const f = fixture();
  for (const changed of [{ ...selector(), actorUid: '../auth' }, { ...selector(), projectId: 'project-1\u2028' },
    { ...selector(), formType: 'unsupported' }, { ...selector(), role: 'admin' }, {}, null]) {
    await assert.rejects(f.reader()(changed), { message: 'LINKED_FIELD_FACTS_DENIED' });
  }
  for (const key of ['tx', 'authApi', 'snapshotAuth', 'snapshotEmployee', 'normalizeProject']) {
    const dependencies = { ...f.dependencies }; delete dependencies[key];
    await assert.rejects(createLinkedFieldFactsReader(dependencies)(selector()));
  }
  assert.equal(f.calls.length, 0);
});
test('live Auth/profile drift, conflicting state or missing explicit enabled evidence denies', async () => {
  for (const mutate of [f => { f.auth.uid = 'other'; }, f => { f.auth.disabled = true; },
    f => { f.auth.emailVerified = false; }, f => { f.auth.email = 'other@example.invalid'; },
    f => { delete f.auth.disabled; }, f => { f.docs.get('users/auth-1').uid = 'other'; },
    f => { f.docs.get('users/auth-1').accountState = 'pending'; }, f => { f.docs.get('users/auth-1').status = 'pending'; },
    f => { f.docs.get('users/auth-1').disabled = true; }, f => { delete f.docs.get('users/auth-1').disabled; }]) {
    const f = fixture(); mutate(f); await denied(f);
  }
});
test('locked/mismatched pair and malformed bound IDs cannot be projected into clean active facts', async () => {
  for (const mutate of [f => { f.docs.get('employeeIdentityLinks/auth-1').operationLock = { operationId: 'pending', lockVersion: 2 }; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').operationLock = null; },
    f => { f.docs.get('employeeIdentityClaims/employee-1').version++; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').state = 'revoked'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').employeeId = '../other'; },
    f => { f.docs.get('employeeIdentityLinks/auth-1').intakeId = '../other'; }]) {
    const f = fixture(); mutate(f); await denied(f); assert.equal(f.calls.some(c => String(c[1]).includes('..')), false);
  }
});
test('selected employee/intake canonical email, IDs and current snapshot hashes are independently bound', async () => {
  for (const mutate of [f => { f.docs.get('employees/employee-1').id = 'other'; },
    f => { f.docs.get('employees/employee-1').emailCanonical = 'other@example.invalid'; },
    f => { f.docs.get('newHireIntakes/intake-1').id = 'other'; },
    f => { f.docs.get('newHireIntakes/intake-1').emailCanonical = 'other@example.invalid'; },
    f => { f.dependencies.snapshotAuth = () => 'a'.repeat(32); },
    f => { f.dependencies.snapshotEmployee = () => 'b'.repeat(32); },
    f => { f.docs.delete('employees/employee-1'); }, f => { f.docs.delete('newHireIntakes/intake-1'); }]) {
    const f = fixture(); mutate(f); await denied(f);
  }
});
test('duplicate employee/intake/UID or employee link records deny with no first/newest fallback', async () => {
  for (const [path, from] of [['employees/duplicate', 'employees/employee-1'], ['newHireIntakes/duplicate', 'newHireIntakes/intake-1'],
    ['employeeIdentityLinks/duplicate', 'employeeIdentityLinks/auth-1']]) {
    const f = fixture(); f.docs.set(path, clone(f.docs.get(from))); await denied(f);
  }
  const f = fixture(); const duplicate = clone(f.docs.get('employeeIdentityLinks/auth-1'));
  duplicate.authUid = 'other-auth'; duplicate.state = 'revoked'; f.docs.set('employeeIdentityLinks/other-auth', duplicate);
  await denied(f); // conservative legacy denial, not proven compatibility
  for (const invalid of [-1, 3, '1', null, NaN]) {
    const f = fixture(); f.dependencies.tx.countMatches = async () => invalid; await denied(f);
  }
});
test('unknown project interpretation has no default and malformed/aliased memberships deny', async () => {
  for (const mutate of [f => { f.docs.delete('projects/project-1'); },
    f => { f.docs.get('projects/project-1').active = false; },
    f => { f.dependencies.normalizeProject = () => ({ id: 'other', active: true, memberUids: ['auth-1'], foremanUids: [] }); },
    f => { f.docs.get('projects/project-1').memberUids = ['auth-1', 'auth-1']; },
    f => { f.docs.get('projects/project-1').memberUids = Array(1); },
    f => { f.docs.get('projects/project-1').memberUids = ['auth-1\n']; },
    f => { f.dependencies.normalizeProject = () => ({ id: 'project-1', active: true, memberUids: ['auth-1'], foremanUids: [], memberEmails: ['employee@example.invalid'] }); }]) {
    const f = fixture(); mutate(f); await denied(f);
  }
});
test('actual authorization/request/payload policies compose, re-reading membership before every attempt', async () => {
  const f = fixture(), authorize = createLinkedFieldAuthorization({ normalizeFormPayload: normalizeFieldFormPayload, readTrustedFacts: f.reader() });
  const body = { projectId: 'project-1', formType: 'harness-checklist', boundedFormPayload: { manufacturer_name: 'Synthetic' },
    correlationId: 'correlation-123', idempotencyKey: 'idempotency-123' };
  assert.equal((await authorize(body, 'auth-1')).allowed, true);
  f.docs.get('projects/project-1').memberUids = [];
  assert.equal((await authorize(body, 'auth-1')).allowed, false);
  assert.equal(f.calls.filter(c => c[0] === 'auth').length, 2);
});
test('trusted Auth class records remain supported while getters and provider errors have fixed denial', async () => {
  const f = fixture(); class AuthRecord { constructor() { Object.assign(this, f.auth); } }
  f.dependencies.authApi.getUser = async () => new AuthRecord(); assert.equal((await f.reader()(selector())).identityFacts.auth.uid, 'auth-1');
  let calls = 0; f.dependencies.authApi.getUser = async () => ({ ...f.auth, get email() { calls++; throw new Error('private'); } });
  await denied(f); assert.equal(calls, 0);
  f.dependencies.tx.get = async () => { throw new Error('secret email/path/token'); }; await denied(f);
});
test('reader remains unwired and has no SDK/default project policy, writer, token or broad query surface', () => {
  for (const name of ['functions/index.js', 'functions-employee-link/index.js']) assert.doesNotMatch(
    fs.readFileSync(new URL('../'+name, import.meta.url), 'utf8'), /linked-field-facts-reader|createLinkedFieldFactsReader/);
  assert.doesNotMatch(fs.readFileSync(new URL('../functions/linked-field-facts-reader.js', import.meta.url), 'utf8'),
    /require\(['"](?:node:)?(?:firebase|https?|child_process)|fetch\(|\.set\(|\.create\(|\.where\(|console\./);
});
