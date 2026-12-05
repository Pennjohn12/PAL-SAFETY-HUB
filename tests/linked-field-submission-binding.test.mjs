import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
const require = createRequire(import.meta.url);
const { decideLinkedProjectAccess } = require('../functions/linked-project-policy');
const { verifyLinkedFieldSubmissionBinding: verify } = require('../functions/linked-field-submission-binding');
const { createEndpointHandlers } = require('../functions-employee-link/endpoint-handlers');
const hash = '0123456789abcdef0123456789abcdef';
function facts() {
  return { request: { projectId: 'A', action: 'employee-field-form-create', formKey: 'harness-checklist' },
    project: { id: 'A', active: true, memberUids: ['auth-1'], foremanUids: [] },
    identityFacts: {
      auth: { uid: 'auth-1', email: 'employee@example.invalid', emailVerified: true, disabled: false },
      profile: { uid: 'auth-1', email: 'employee@example.invalid', accountState: 'active', disabled: false },
      link: { authUid: 'auth-1', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
        intakeId: 'intake-1', state: 'active', version: 3, authSnapshotHash: hash, employeeSnapshotHash: hash },
      employee: { id: 'employee-1', snapshotHash: hash, matchCount: 1, intakeMatchCount: 1 },
      uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 3 } };
}

test('rederives exact immutable binding without returning or mutating the supplied candidate', () => {
  const f = facts(), candidate = structuredClone(decideLinkedProjectAccess(f)), before = structuredClone(candidate);
  const result = verify(candidate, f, 'auth-1');
  assert.deepEqual(result, candidate); assert.notEqual(result, candidate);
  assert.notEqual(result.binding, candidate.binding); assert.ok(Object.isFrozen(result.binding));
  assert.deepEqual(candidate, before); candidate.binding.projectId = 'B';
  assert.equal(result.binding.projectId, 'A');
});

test('malformed allowed=true and every candidate binding-field substitution fail fixed and closed', () => {
  const f = facts(), candidate = decideLinkedProjectAccess(f);
  const malformed = [null, {}, { allowed: true }, { ...candidate, code: 'attacker-controlled' },
    { ...candidate, extra: 'token=private' }, { ...candidate, binding: { ...candidate.binding, extra: true } }];
  for (const key of Object.keys(candidate.binding)) {
    const changed = structuredClone(candidate); changed.binding[key] = 'changed'; malformed.push(changed);
    const missing = structuredClone(candidate); delete missing.binding[key]; malformed.push(missing);
  }
  for (const value of malformed) assert.deepEqual(verify(value, f, 'auth-1'),
    { allowed: false, code: 'LINKED_FIELD_BINDING_DENIED' });
});

test('fresh membership/account/link denial supersedes an earlier valid allow decision', () => {
  const mutations = [f => { f.project.memberUids = []; }, f => { f.project.active = false; },
    f => { f.identityFacts.auth.disabled = true; }, f => { f.identityFacts.auth.emailVerified = false; },
    f => { f.identityFacts.profile.disabled = true; }, f => { f.identityFacts.profile.accountState = 'pending'; },
    f => { f.identityFacts.link.state = 'revoked'; }, f => { f.identityFacts.uniqueness.known = false; }];
  for (const mutate of mutations) {
    const f = facts(), candidate = decideLinkedProjectAccess(f); mutate(f);
    assert.equal(verify(candidate, f, 'auth-1').allowed, false);
  }
});

test('current relink/version/project/form changes cannot reuse the previous binding', () => {
  const mutations = [f => { f.identityFacts.link.version = f.identityFacts.expectedVersion = 4; },
    f => { f.identityFacts.link.employeeId = f.identityFacts.employee.id = 'employee-2'; },
    f => { f.request.projectId = f.project.id = 'B'; },
    f => { f.request.formKey = 'incident-report'; }];
  for (const mutate of mutations) {
    const f = facts(), candidate = decideLinkedProjectAccess(f); mutate(f);
    assert.equal(decideLinkedProjectAccess(f).allowed, true); // otherwise valid fresh authority
    assert.equal(verify(candidate, f, 'auth-1').allowed, false);
  }
});

test('server actor, action and malformed/prototype/getter inputs cannot provide authority or leak', () => {
  const f = facts(), candidate = decideLinkedProjectAccess(f);
  for (const actor of ['other', 'auth-1\n', '', null, { uid: 'auth-1' }]) {
    assert.equal(verify(candidate, f, actor).allowed, false);
  }
  f.request.action = 'project-get'; f.request.formKey = null;
  assert.equal(verify(decideLinkedProjectAccess(f), f, 'auth-1').allowed, false);
  const evil = Object.create({ inherited: true }); Object.assign(evil, candidate);
  assert.equal(verify(evil, facts(), 'auth-1').allowed, false);
  const throwing = { get allowed() { throw new Error('private token/path'); }, code: candidate.code, binding: candidate.binding };
  assert.deepEqual(verify(throwing, facts(), 'auth-1'), { allowed: false, code: 'LINKED_FIELD_BINDING_DENIED' });
  const extra = structuredClone(candidate); extra[Symbol('hidden')] = true;
  assert.equal(verify(extra, facts(), 'auth-1').allowed, false);
  const hidden = structuredClone(candidate); Object.defineProperty(hidden, 'extra', { value: true });
  assert.equal(verify(hidden, facts(), 'auth-1').allowed, false);
});

test('actual P8 handler with the unwired verification adapter rejects malformed provider decisions before writer', async () => {
  const f = facts(), calls = [];
  let candidate = { allowed: true };
  const handlers = createEndpointHandlers({ service: {},
    authorizeProject: async request => verify(candidate, f, request.auth.uid),
    submitFieldForm: async (_request, decision) => { calls.push(decision.binding); return { status: 'accepted' }; } });
  const request = { auth: { uid: 'auth-1' }, data: { projectId: 'A' } };
  await assert.rejects(handlers.submitLinkedEmployeeFieldFormV2(request)); assert.equal(calls.length, 0);
  candidate = decideLinkedProjectAccess(f);
  await handlers.submitLinkedEmployeeFieldFormV2(request); assert.equal(calls.length, 1);
  f.project.memberUids = [];
  await assert.rejects(handlers.submitLinkedEmployeeFieldFormV2(request)); assert.equal(calls.length, 1);
});

test('new verifier remains unwired in both deployable codebase entry points', () => {
  for (const path of ['functions/index.js', 'functions-employee-link/index.js']) {
    assert.doesNotMatch(fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8'),
      /linked-field-submission-binding|verifyLinkedFieldSubmissionBinding/);
  }
});
