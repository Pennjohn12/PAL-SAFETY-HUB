import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createEndpointHandlers } = require('../functions-employee-link/endpoint-handlers.js');
const { safeCallableError } = require('../functions-employee-link/callable-error.js');

function fixture(overrides = {}) {
  const calls = [];
  const service = Object.fromEntries(['createPending', 'approve', 'revoke', 'relink', 'resumeStatus']
    .map(name => [name, async (context, data) => { calls.push({ name, context, data }); return { status: 'ok' }; }]));
  return { calls, handlers: createEndpointHandlers({ service, ...overrides }) };
}

test('seven handlers use server auth context and exact reviewed lifecycle surface', async () => {
  const f = fixture({ requirePrivilegedActor: async () => true, requireAdminAuthority: async () => true,
    requireFreshMfa: async () => true, requireDifferentApprover: async () => true,
    readEmployeeCenter: async () => ({ employee: 'bounded' }), authorizeProject: async () => ({ allowed: true }),
    submitFieldForm: async () => ({ accepted: true }) });
  assert.deepEqual(Object.keys(f.handlers).sort(), ['approveEmployeeLinkV1', 'createEmployeeLinkPendingV1',
    'getMyLinkedEmployeeCenterV2', 'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
    'revokeEmployeeLinkV1', 'submitLinkedEmployeeFieldFormV2'].sort());
  const request = { auth: { uid: 'office-1' }, data: { targetAuthUid: 'target-1' } };
  await f.handlers.createEmployeeLinkPendingV1(request);
  assert.equal(f.calls[0].name, 'createPending');
  assert.equal(f.calls[0].context.auth.uid, 'office-1');
});

test('authority-changing, legacy read, and project submission paths fail closed without dependencies', async () => {
  const f = fixture();
  await assert.rejects(f.handlers.createEmployeeLinkPendingV1({ auth: { uid: 'office-1' }, data: {} }), /privileged/);
  await assert.rejects(f.handlers.approveEmployeeLinkV1({ auth: { uid: 'admin-2' }, data: {} }), /Current Admin authority/);
  assert.throws(() => f.handlers.getMyLinkedEmployeeCenterV2({ auth: { uid: 'employee-1' } }), /not enabled/);
  await assert.rejects(f.handlers.submitLinkedEmployeeFieldFormV2({ auth: { uid: 'employee-1' }, data: {} }), /Package 10/);
});

test('approval requires both fresh MFA and a different approver', async () => {
  const events = [];
  const f = fixture({ requireAdminAuthority: async () => events.push('admin'), requireFreshMfa: async () => events.push('mfa'),
    requireDifferentApprover: async (_request, context) => events.push(`different:${context}`) });
  await f.handlers.approveEmployeeLinkV1({ auth: { uid: 'admin-2' }, data: {} });
  assert.deepEqual(events, ['admin', 'mfa', 'different:direct-approve']);
  assert.equal(f.calls[0].name, 'approve');
});

test('callable error shaping preserves bounded codes and hides arbitrary internals', () => {
  assert.deepEqual(safeCallableError({ code: 'permission-denied', message: 'Employee-link action denied.' }),
    { code: 'permission-denied', message: 'Employee-link action denied.' });
  const safe = safeCallableError({ code: 'unknown', message: 'uid=user email=x token=secret path=/users/x' });
  assert.deepEqual(safe, { code: 'internal', message: 'Employee-link operation failed.' });
  for (const code of ['unauthenticated', 'invalid-argument', 'permission-denied', 'failed-precondition', 'already-exists', 'aborted']) {
    const shaped = safeCallableError({ code, message: 'uid=user email=x@example.invalid token=secret /users/x' });
    assert.equal(shaped.code, code);
    assert.doesNotMatch(shaped.message, /uid=|email=|token=|\/users\//);
  }
});

test('Admin authority is mandatory for approve revoke and relink but not create pending', async () => {
  const deniedAdmin = async () => { const error = new Error('provider leaked admin@example.invalid'); error.code = 'permission-denied'; throw error; };
  const f = fixture({ requirePrivilegedActor: async () => true, requireAdminAuthority: deniedAdmin, requireFreshMfa: async () => true,
    requireDifferentApprover: async () => true });
  await f.handlers.createEmployeeLinkPendingV1({ auth: { uid: 'office-1' }, data: {} });
  for (const name of ['approveEmployeeLinkV1', 'revokeEmployeeLinkV1', 'relinkEmployeeIdentityV1']) {
    await assert.rejects(f.handlers[name]({ auth: { uid: 'office-1' }, data: {} }), /provider leaked/);
  }
  assert.deepEqual(f.calls.map(call => call.name), ['createPending']);
});

test('recovery applies action-specific live guards before exact service resume', async () => {
  const events = [];
  const f = fixture({ requirePrivilegedActor: async () => events.push('privileged'),
    requireAdminAuthority: async () => events.push('admin'),
    requireFreshMfa: async () => events.push('mfa'),
    requireDifferentApprover: async (_request, context) => events.push(`different:${context}`) });
  const request = action => ({ auth: { uid: 'admin-2' }, data: { action } });
  await f.handlers.resumeMyEmployeeLinkOperationV1(request('create-pending'));
  assert.deepEqual(events, ['privileged']);
  for (const [action, expected] of [['approve', ['admin', 'mfa', 'different:approve-recovery']],
    ['revoke', ['admin', 'mfa']], ['relink', ['admin', 'mfa']]]) {
    events.length = 0;
    await f.handlers.resumeMyEmployeeLinkOperationV1(request(action));
    assert.deepEqual(events, expected, action);
  }
  assert.equal(f.calls.filter(call => call.name === 'resumeStatus').length, 4);
  await assert.rejects(f.handlers.resumeMyEmployeeLinkOperationV1(request('unknown')), /Recovery action is invalid/);
});

test('create pending requires general privileged MFA evidence without the freshness gate', async () => {
  const events = [];
  const f = fixture({ requirePrivilegedActor: async () => events.push('privileged'),
    requireAdminAuthority: async () => events.push('admin'), requireFreshMfa: async () => events.push('fresh') });
  await f.handlers.createEmployeeLinkPendingV1({ auth: { uid: 'office-1' }, data: {} });
  assert.deepEqual(events, ['privileged']);
});
