import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createEndpointHandlers } = require('../functions-employee-link/endpoint-handlers.js');
const { createPrivilegedAuthPolicy } = require('../functions-employee-link/privileged-auth-policy.js');
const { decideLinkedProjectAccess } = require('../functions/linked-project-policy.js');
const NOW = 2_000_000_000;
const HASH = '0123456789abcdef0123456789abcdef';
const FORMS = ['harness-checklist', 'scissor-lift-inspection', 'scaffold-checklist', 'incident-report',
  'decon-setup-checklist', 'ppe-inspection-checklist', 'respirator-checklist', 'demolition-safety-checklist'];

function privileged() {
  const reads = [], calls = [];
  const state = {
    profile: { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
      disabled: false, accountState: 'active' },
    user: { uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
      tokensValidAfterTime: new Date((NOW - 3600) * 1000).toISOString(),
      multiFactor: { enrolledFactors: [{ uid: 'factor-1', factorId: 'phone' }] } }
  };
  const policy = createPrivilegedAuthPolicy({ nowSeconds: () => NOW,
    readProfile: async uid => { reads.push(['profile', uid]); return structuredClone(state.profile); },
    authApi: { getUser: async uid => { reads.push(['auth', uid]); return structuredClone(state.user); } } });
  const service = Object.fromEntries(['createPending', 'approve', 'revoke', 'relink', 'resumeStatus']
    .map(name => [name, async context => { calls.push({ name, context }); return { status: 'ok' }; }]));
  return { state, reads, calls, handlers: createEndpointHandlers({ service, ...policy }),
    request: (age = 60, action = 'revoke') => ({ auth: { uid: 'admin-1', token: {
      email: 'admin@example.invalid', email_verified: true, auth_time: NOW - age, iat: NOW,
      firebase: { sign_in_second_factor: 'phone', second_factor_identifier: 'factor-1' } } }, data: { action } }) };
}

test('P8 lifecycle uses actual P9 phone-factor/current-Admin/freshness policy before service', async () => {
  const f = privileged();
  await f.handlers.revokeEmployeeLinkV1(f.request());
  await f.handlers.relinkEmployeeIdentityV1(f.request());
  await f.handlers.resumeMyEmployeeLinkOperationV1(f.request(60, 'revoke'));
  assert.deepEqual(f.calls.map(c => c.name), ['revoke', 'relink', 'resumeStatus']);
  assert.equal(f.reads.length, 6); // one current profile + Auth lookup per request, shared by both guards
  assert.ok(f.reads.every(([, uid]) => uid === 'admin-1'));
});

test('P9 stale/revoked/disabled/mismatched-factor evidence blocks actual P8 direct and recovery handlers', async () => {
  const mutations = [
    f => { f.state.profile.disabled = true; },
    f => { f.state.profile.accountState = 'new-staff-setup-pending'; },
    f => { f.state.profile.status = 'pending'; },
    f => { f.state.user.disabled = true; },
    f => { f.state.user.emailVerified = false; },
    f => { f.state.user.email = 'other@example.invalid'; },
    f => { f.state.user.multiFactor.enrolledFactors = []; },
    f => { f.state.user.multiFactor.enrolledFactors[0].uid = 'replacement'; },
    f => { f.state.user.tokensValidAfterTime = new Date(NOW * 1000).toISOString(); },
    f => { f.state.profile.role = 'office'; f.state.profile.accessLevel = 'office'; }
  ];
  for (const mutate of mutations) for (const action of ['direct', 'recovery']) {
    const f = privileged(); mutate(f);
    const request = f.request(); request.auth.token.role = 'admin'; request.data.admin = true;
    await assert.rejects(action === 'direct' ? f.handlers.revokeEmployeeLinkV1(request)
      : f.handlers.resumeMyEmployeeLinkOperationV1(request));
    assert.equal(f.calls.length, 0);
  }
  for (const action of ['direct', 'recovery']) {
    const f = privileged();
    await assert.rejects(action === 'direct' ? f.handlers.relinkEmployeeIdentityV1(f.request(301))
      : f.handlers.resumeMyEmployeeLinkOperationV1(f.request(301, 'relink')));
    assert.equal(f.calls.length, 0);
  }
});

test('P9 exact five-minute boundary and Office create policy survive P8 composition', async () => {
  const f = privileged();
  await f.handlers.revokeEmployeeLinkV1(f.request(300));
  assert.equal(f.calls.length, 1);
  const office = privileged(); office.state.profile.role = office.state.profile.accessLevel = 'office';
  await office.handlers.createEmployeeLinkPendingV1(office.request(600, 'create-pending'));
  await assert.rejects(office.handlers.revokeEmployeeLinkV1(office.request()));
  assert.deepEqual(office.calls.map(c => c.name), ['createPending']);
});

function projectFixture() {
  const reads = [], writes = [];
  const state = { identityFacts: {
    auth: { uid: 'auth-1', email: 'employee@example.invalid', emailVerified: true, disabled: false },
    profile: { uid: 'auth-1', email: 'employee@example.invalid', accountState: 'active', disabled: false },
    link: { authUid: 'auth-1', authEmailCanonical: 'employee@example.invalid', employeeId: 'employee-1',
      intakeId: 'intake-1', state: 'active', version: 3, authSnapshotHash: HASH, employeeSnapshotHash: HASH },
    employee: { id: 'employee-1', snapshotHash: HASH, matchCount: 1, intakeMatchCount: 1 },
    uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 3 },
    projects: { A: { id: 'A', active: true, memberUids: ['auth-1'], foremanUids: [] },
      B: { id: 'B', active: true, memberUids: [], foremanUids: [] } }, fail: false };
  const handlers = createEndpointHandlers({ service: {}, authorizeProject: async request => {
    reads.push([request.auth.uid, request.data.projectId]);
    if (state.fail) throw new Error('synthetic provider unavailable');
    const identityFacts = structuredClone(state.identityFacts);
    // Fixture trusted-reader binding, not a production reader or transaction.
    if (identityFacts.auth.uid !== request.auth.uid) return { allowed: false };
    return decideLinkedProjectAccess({ request: { projectId: request.data.projectId,
      action: 'employee-field-form-create', formKey: request.data.formKey }, identityFacts,
      project: structuredClone(state.projects[request.data.projectId]) });
  }, submitFieldForm: async (_request, decision) => {
    writes.push(structuredClone(decision.binding)); return { status: 'accepted' };
  } });
  const request = (projectId = 'A', formKey = FORMS[0]) => ({ auth: { uid: 'auth-1' }, data: { projectId, formKey } });
  return { state, reads, writes, request, handlers, submit: r => handlers.submitLinkedEmployeeFieldFormV2(r) };
}

test('actual P8 handler and P10 linked policy compose for all eight exact-UID form bindings', async () => {
  const f = projectFixture();
  for (const formKey of FORMS) {
    await f.submit(f.request('A', formKey));
    assert.deepEqual(f.writes.at(-1), { projectId: 'A', authUid: 'auth-1', employeeId: 'employee-1',
      linkVersion: 3, action: 'employee-field-form-create', formKey });
  }
  assert.equal(f.writes.length, 8);
  f.state.projects.A.memberUids = []; f.state.projects.A.foremanUids = ['auth-1'];
  await f.submit(f.request()); assert.equal(f.writes.length, 9);
});

test('cross-project and guessed IDs cannot reach the writer through the actual handler', async () => {
  const f = projectFixture();
  for (const id of ['B', 'guessed-job-42', '../B']) {
    const request = f.request(id); request.data.uid = 'admin'; request.data.role = 'admin';
    request.data.projectName = 'A'; request.data.jobNumber = 'A';
    await assert.rejects(f.submit(request));
  }
  assert.equal(f.writes.length, 0);
  const request = f.request(); request.auth.uid = 'different-auth';
  await assert.rejects(f.submit(request)); assert.equal(f.writes.length, 0);
});

test('otherwise-assigned P8 identity/P9 account denial prevents P10 writer invocation', async () => {
  const mutations = [
    s => { s.identityFacts.auth.disabled = true; }, s => { s.identityFacts.auth.emailVerified = false; },
    s => { s.identityFacts.profile.disabled = true; }, s => { s.identityFacts.profile.accountState = 'pending'; },
    s => { s.identityFacts.link.state = 'revoked'; }, s => { s.identityFacts.expectedVersion = 2; },
    s => { s.identityFacts.uniqueness.known = false; }, s => { s.identityFacts.employee.matchCount = 2; },
    s => { s.projects.A.active = false; }, s => { s.projects.A.memberUids = ['auth-1', 'auth-1']; }
  ];
  for (const mutate of mutations) {
    const f = projectFixture(); mutate(f.state);
    await assert.rejects(f.submit(f.request())); assert.equal(f.writes.length, 0);
  }
});

test('membership revocation is reevaluated on the next invocation without removing independent B access', async () => {
  const f = projectFixture(); f.state.projects.B.memberUids = ['auth-1'];
  await f.submit(f.request('A')); f.state.projects.A.memberUids = [];
  await assert.rejects(f.submit(f.request('A'))); assert.equal(f.writes.length, 1);
  await f.submit(f.request('B')); assert.equal(f.writes.length, 2);
  assert.equal(f.writes.at(-1).projectId, 'B');
});

test('project reader failure and malformed server facts never call the writer', async () => {
  const f = projectFixture(); f.state.fail = true;
  await assert.rejects(f.submit(f.request())); assert.equal(f.writes.length, 0);
  f.state.fail = false; f.state.projects.A.memberEmails = ['employee@example.invalid'];
  await assert.rejects(f.submit(f.request())); assert.equal(f.writes.length, 0);
  await assert.rejects(f.submit(f.request('A', 'unknown-form'))); assert.equal(f.writes.length, 0);
});
