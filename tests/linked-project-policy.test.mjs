import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { decideLinkedProjectAccess: decide } = require('../functions/linked-project-policy');
const hash = '0123456789abcdef0123456789abcdef';
function facts() {
  return {
    request: { projectId: 'project-1', action: 'employee-field-form-create', formKey: 'harness-checklist' },
    project: { id: 'project-1', active: true, memberUids: ['auth-1'], foremanUids: [] },
    identityFacts: {
      auth: { uid: 'auth-1', email: 'employee@example.invalid', emailVerified: true, disabled: false },
      profile: { uid: 'auth-1', email: 'employee@example.invalid', accountState: 'active', disabled: false },
      link: { authUid: 'auth-1', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
        intakeId: 'intake-1', state: 'active', version: 3, authSnapshotHash: hash, employeeSnapshotHash: hash },
      employee: { id: 'employee-1', snapshotHash: hash, matchCount: 1, intakeMatchCount: 1 },
      uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 3,
    },
  };
}
test('exact linked member and foreman receive only bounded project bindings', () => {
  const x = facts();
  assert.deepEqual(decide(x), { allowed: true, code: 'LINKED_PROJECT_ALLOWED', binding: {
    projectId: 'project-1', authUid: 'auth-1', employeeId: 'employee-1', linkVersion: 3,
    action: 'employee-field-form-create', formKey: 'harness-checklist',
  } });
  x.project.memberUids = []; x.project.foremanUids = ['auth-1'];
  x.request.action = 'project-get'; x.request.formKey = null;
  assert.equal(decide(x).allowed, true);
  for (const key of ['harness-checklist', 'scissor-lift-inspection', 'scaffold-checklist',
    'incident-report', 'decon-setup-checklist', 'ppe-inspection-checklist',
    'respirator-checklist', 'demolition-safety-checklist']) {
    x.request.action = 'employee-field-form-create'; x.request.formKey = key;
    assert.equal(decide(x).allowed, true, key);
  }
});
test('cross-project, unassigned, ineligible and malformed membership deny', () => {
  const mutations = [
    x => { x.project.id = 'other'; }, x => { x.project.memberUids = []; },
    x => { x.project.active = false; }, x => { x.project.active = 'true'; },
    x => { x.project.memberUids = ['auth-1', 'auth-1']; },
    x => { x.project.foremanUids = ['bad/path']; },
    x => { x.project.foremanUids = ['auth-1\n']; },
    x => { x.project.memberUids = ['auth-1', null]; },
    x => { x.project.memberUids = ['auth-1', ,]; },
    x => { x.project.foremanUids = ['auth-1', ,]; },
    x => { x.project.memberUids = Array(501).fill('auth-1'); },
    x => { delete x.project.memberUids; },
  ];
  for (const mutate of mutations) { const x = facts(); mutate(x); assert.equal(decide(x).allowed, false); }
});
test('legacy email, creator, role, assignment and browser authority cannot add access', () => {
  for (const field of ['memberEmails', 'foremanEmails', 'createdBy', 'assignedProjectIds', 'role', 'allowed']) {
    const x = facts(); x.project[field] = field === 'role' ? 'admin' : ['auth-1'];
    assert.equal(decide(x).allowed, false, field);
  }
  const x = facts(); x.request.projectName = 'guessed'; assert.equal(decide(x).allowed, false);
});
test('existing identity policy denies revoked, disabled, unverified, stale and duplicate evidence', () => {
  const mutations = [
    x => { x.identityFacts.auth.emailVerified = false; },
    x => { x.identityFacts.auth.disabled = true; },
    x => { x.identityFacts.profile.disabled = true; },
    x => { x.identityFacts.link.state = 'revoked'; },
    x => { x.identityFacts.expectedVersion = 2; },
    x => { x.identityFacts.employee.matchCount = 2; },
    x => { x.identityFacts.auth.email = 'other@example.invalid'; },
    x => { x.identityFacts.profile.accountState = 'role-change-pending'; },
    x => { x.identityFacts.uniqueness.known = false; },
    x => { x.identityFacts.uniqueness.activeLinksForEmployee = 2; },
  ];
  for (const mutate of mutations) { const x = facts(); mutate(x); assert.equal(decide(x).allowed, false); }
});
test('unsupported actions/forms and malformed input fail with fixed output', () => {
  for (const mutate of [x => { x.request.formKey = 'daily-safety-meeting'; },
    x => { x.request.action = 'delete-project'; }, x => { x.request.projectId = '../secret'; },
    x => { x.request.action = 'project-get'; },
    x => { x.request.projectId = 'project-1\n'; }]) {
    const x = facts(); mutate(x); assert.equal(decide(x).allowed, false);
  }
  for (const x of [null, {}, { request: 'secret-token' }]) {
    assert.deepEqual(decide(x), { allowed: false, code: 'INVALID_PROJECT_FACTS' });
  }
});
