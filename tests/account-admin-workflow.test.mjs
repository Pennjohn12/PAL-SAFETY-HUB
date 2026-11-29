import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const workflow = require('../functions/account-admin-workflow.js');

const request = (overrides = {}) => workflow.normalizeRequest({
  action: 'assign-role', targetUid: 'target-1', nextRole: 'foreman',
  reason: 'Approved PAL role change', idempotencyKey: 'PAL_ACCOUNT_123456', ...overrides
});
const actor = { uid: 'admin-1', email: 'admin@example.invalid' };

test('account administration requires exact bounded actions and identifiers', () => {
  assert.equal(request().nextRole, 'foreman');
  assert.throws(() => request({ action: 'delete' }), /Invalid/);
  assert.throws(() => request({ idempotencyKey: 'short' }), /Invalid/);
  assert.throws(() => request({ nextRole: 'owner' }), /Unsupported/);
});

test('actor must be a verified active Admin', () => {
  const profile = { role: 'admin', disabled: false };
  assert.equal(workflow.requireActor({ auth: { uid: 'a', token: { email_verified: true } }, profile }).uid, 'a');
  assert.throws(() => workflow.requireActor({ auth: { uid: 'a', token: { email_verified: false } }, profile }), /Admin/);
  assert.throws(() => workflow.requireActor({ auth: { uid: 'a', token: { email_verified: true } }, profile: { role: 'admin', disabled: true } }), /Admin/);
});

test('self change disabled target unsupported transition and final Admin fail closed', () => {
  const target = { uid: 'target-1', role: 'admin', disabled: false };
  assert.throws(() => workflow.authorizeChange({ actor: { uid: 'target-1' }, targetProfile: target, request: request(), activeAdminCount: 2 }), /Self/);
  const targetAuth = { emailVerified: true, disabled: false };
  assert.throws(() => workflow.authorizeChange({ actor, targetProfile: { ...target, disabled: true }, targetAuth, request: request(), activeAdminCount: 2 }), /re-enable/);
  assert.throws(() => workflow.authorizeChange({ actor, targetProfile: target, targetAuth, request: request({ nextRole: 'office' }), activeAdminCount: 1 }), /final active Admin/);
});

test('disable and re-enable use separate account-state decisions', () => {
  const active = { uid: 'target-1', role: 'employee', disabled: false };
  assert.equal(workflow.authorizeChange({ actor, targetProfile: active, request: request({ action: 'disable', nextRole: '' }), activeAdminCount: 2 }).state, 'active');
  assert.throws(() => workflow.authorizeChange({ actor, targetProfile: active, targetAuth: { emailVerified: true }, request: request({ action: 'reenable', nextRole: 'employee' }), activeAdminCount: 2 }), /not disabled/);
  assert.equal(workflow.authorizeChange({ actor, targetProfile: { ...active, disabled: true }, targetAuth: { emailVerified: true }, request: request({ action: 'reenable', nextRole: 'employee' }), activeAdminCount: 2 }).state, 'disabled');
});

test('full request fingerprint binds role and normalized reason', () => {
  const first = request();
  const same = request({ reason: 'Approved   PAL role change' });
  const changedRole = request({ nextRole: 'office' });
  assert.equal(workflow.requestFingerprint(actor.uid, first), workflow.requestFingerprint(actor.uid, same));
  assert.notEqual(workflow.requestFingerprint(actor.uid, first), workflow.requestFingerprint(actor.uid, changedRole));
});

test('target identity and operation lock are exact', () => {
  const profile = { uid: 'target-1', email: 'person@example.invalid', role: 'employee', accessLevel: 'employee', disabled: false,
    accountAdminLock: { operationId: 'op-1', version: 3 } };
  assert.equal(workflow.requireExactIdentity(profile, { uid: 'target-1', email: 'PERSON@example.invalid' }, 'target-1').email, 'person@example.invalid');
  assert.throws(() => workflow.requireExactIdentity({ ...profile, email: '' }, { uid: 'target-1', email: 'person@example.invalid' }, 'target-1'), /identity/);
  assert.equal(workflow.requireOperationLock(profile, 'op-1', 3), true);
  assert.throws(() => workflow.requireOperationLock(profile, 'op-2', 3), /lock/);
});

test('pending retry and finish reject changed requests concurrent locks and stale state', () => {
  const req = request();
  const fingerprint = workflow.requestFingerprint(actor.uid, req);
  const profile = { uid: 'target-1', email: 'person@example.invalid', role: 'foreman', accessLevel: 'foreman',
    admin: false, isAdmin: false, disabled: false, accountState: 'active', accountAdminLock: { operationId: 'op-1', version: 4 } };
  const operation = { status: 'pending', policyVersion: workflow.POLICY_VERSION, requestFingerprint: fingerprint,
    operationVersion: 4, pendingSnapshot: workflow.profileSecuritySnapshot(profile) };
  const args = { operation, requestFingerprint: fingerprint, profile,
    authUser: { uid: 'target-1', email: 'person@example.invalid' }, targetUid: 'target-1', operationId: 'op-1' };
  assert.equal(workflow.requirePendingOperation(args), 'pending');
  assert.equal(workflow.requireFinishState(args), true);
  assert.throws(() => workflow.requirePendingOperation({ ...args, requestFingerprint: 'different' }), /Idempotency/);
  assert.throws(() => workflow.requireFinishState({ ...args, profile: { ...profile, accountAdminLock: { operationId: 'op-2', version: 4 } } }), /lock/);
  assert.throws(() => workflow.requireFinishState({ ...args, profile: { ...profile, role: 'office' } }), /Stale/);
});

test('bootstrap authority is explicit and target Auth must be verified for privilege', () => {
  assert.equal(workflow.requireActor({ auth: { uid: 'bootstrap', token: { email_verified: true } },
    profile: { role: 'employee', disabled: false }, effectiveAdmin: true }).uid, 'bootstrap');
  assert.throws(() => workflow.authorizeChange({ actor, targetProfile: { uid: 'target-1', role: 'employee', disabled: false },
    targetAuth: { emailVerified: false, disabled: false }, request: request(), activeAdminCount: 2 }), /verified and active/);
});

test('contradictory active plus disabled profile resolves fail closed', () => {
  assert.equal(workflow.currentAccountState({ accountState: 'active', disabled: true, role: 'admin' }), 'disabled');
  assert.equal(workflow.currentAccountState({ accountState: 'disabled', disabled: false, role: 'admin' }), 'disabled');
  assert.equal(workflow.currentAccountState({ accountState: 'role-change-pending', disabled: false, role: 'admin' }), 'role-change-pending');
  assert.equal(workflow.currentAccountState({ accountState: 'disable-pending', disabled: true }), 'disable-pending');
});

test('role change prepare is denied and only atomic finish activates the new role', () => {
  const pending = workflow.pendingProfileUpdate('assign-role', { operationId: 'op-role', version: 2 }, 'employee');
  assert.deepEqual(pending, { disabled: true, accountState: 'role-change-pending',
    accountAdminLock: { operationId: 'op-role', version: 2 } });
  assert.equal(workflow.currentAccountState({ role: 'employee', accessLevel: 'employee', ...pending }), 'role-change-pending');
  const final = workflow.finalProfileUpdate('assign-role', 'admin');
  assert.deepEqual(final, { role: 'admin', accessLevel: 'admin', admin: true, isAdmin: true, disabled: false, accountState: 'active' });
});

test('disable fails closed when Auth operations fail and remains retryable', async () => {
  const calls = [];
  await assert.rejects(workflow.runDisableSequence({
    denyProfile: async () => calls.push('profile-denied'),
    disableAuth: async () => { calls.push('auth-disable'); throw new Error('synthetic auth failure'); },
    revokeTokens: async () => calls.push('revoke'),
    finishDisabled: async () => calls.push('finish')
  }), /synthetic auth failure/);
  assert.deepEqual(calls, ['profile-denied', 'auth-disable']);
});

test('re-enable activates profile only after Auth enable and revocation', async () => {
  const calls = [];
  await workflow.runReenableSequence({
    keepProfileDenied: async () => calls.push('profile-denied'),
    enableAuth: async () => calls.push('auth-enable'),
    revokeTokens: async () => calls.push('revoke'),
    finishActive: async () => calls.push('profile-active')
  });
  assert.deepEqual(calls, ['profile-denied', 'auth-enable', 'revoke', 'profile-active']);
});

test('every role change stays denied until revocation and atomic finish', async () => {
  const calls = [];
  await workflow.runRoleSequence({
    denyProfile: async () => calls.push('profile-denied'), revokeTokens: async () => calls.push('revoke'),
    finishActive: async () => calls.push('finish-active')
  });
  assert.deepEqual(calls, ['profile-denied', 'revoke', 'finish-active']);
});

test('real coordinator returns completed duplicate without repeating Auth work', async () => {
  const calls = [];
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: async () => ({ request: { action: 'disable', targetUid: 'target-1' }, prepared: {
      status: 'complete', revokeRequired: true, executionPlan: [],
      result: { status: 'complete', action: 'disable', targetUid: 'target-1', finalState: 'disabled' }
    } }),
    updateAuth: async () => calls.push('auth'), revokeTokens: async () => calls.push('revoke'),
    finish: async () => calls.push('finish')
  });
  const result = await coordinate({ auth: {}, data: {}, action: 'disable' });
  assert.equal(result.duplicate, true);
  assert.deepEqual(calls, []);
});

test('real coordinator leaves a prepared disable retryable after Auth or finish failure', async () => {
  const calls = [];
  let finishAttempts = 0;
  const context = { request: { action: 'disable', targetUid: 'target-1' }, prepared: { status: 'pending', revokeRequired: true,
    executionPlan: ['disable-auth', 'revoke-tokens', 'finish-disabled'] } };
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: async () => { calls.push('prepare'); return context; },
    updateAuth: async () => calls.push('disable-auth'),
    revokeTokens: async () => calls.push('revoke'),
    finish: async () => { finishAttempts += 1; calls.push('finish'); if (finishAttempts === 1) throw new Error('synthetic finish race'); return { status: 'complete' }; }
  });
  await assert.rejects(coordinate({ auth: {}, data: {}, action: 'disable' }), /finish race/);
  assert.deepEqual(calls, ['prepare', 'disable-auth', 'revoke', 'finish']);
  const result = await coordinate({ auth: {}, data: {}, action: 'disable' });
  assert.equal(result.status, 'complete');
  assert.deepEqual(calls.slice(4), ['prepare', 'disable-auth', 'revoke', 'finish']);
});

test('real coordinator performs no Auth work when transaction-fresh actor authority is denied', async () => {
  const calls = [];
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: async () => { throw new Error('Verified active Admin required.'); },
    updateAuth: async () => calls.push('auth'), revokeTokens: async () => calls.push('revoke'),
    finish: async () => calls.push('finish')
  });
  await assert.rejects(coordinate({ auth: {}, data: {}, action: 'disable' }), /Verified active Admin required/);
  assert.deepEqual(calls, []);
});

test('real coordinator revokes every role change before the atomic active finish', async () => {
  const calls = [];
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: async () => { calls.push('prepare-denied'); return {
      request: { action: 'assign-role', targetUid: 'target-1' }, prepared: { status: 'pending', revokeRequired: true,
        executionPlan: ['revoke-tokens', 'finish-active'] }
    }; },
    updateAuth: async () => calls.push('auth-update'), revokeTokens: async () => calls.push('revoke'),
    finish: async () => { calls.push('atomic-finish'); return { status: 'complete' }; }
  });
  await coordinate({ auth: {}, data: {}, action: 'assign-role' });
  assert.deepEqual(calls, ['prepare-denied', 'revoke', 'atomic-finish']);
});

test('coordinator rejects missing tampered or cross-action plans before external work', async () => {
  for (const prepared of [{ status: 'pending' },
    { status: 'pending', revokeRequired: true, executionPlan: ['disable-auth', 'finish-disabled'] },
    { status: 'pending', revokeRequired: false, executionPlan: ['revoke-tokens', 'finish-active'] },
    { status: 'pending', revokeRequired: true, executionPlan: ['unknown-step'] }]) {
    const calls = [];
    const coordinate = workflow.createAccountAdminCoordinator({ prepare: async () => ({
      request: { action: 'assign-role', targetUid: 'target-1' }, prepared }),
    updateAuth: async () => calls.push('auth'), revokeTokens: async () => calls.push('revoke'),
    finish: async () => calls.push('finish') });
    await assert.rejects(coordinate({ auth: {}, data: {}, action: 'assign-role' }), /lifecycle/);
    assert.deepEqual(calls, []);
  }
  const calls = [];
  const crossAction = workflow.createAccountAdminCoordinator({ prepare: async () => ({
    request: { action: 'disable', targetUid: 'target-1' }, prepared: { status: 'pending', revokeRequired: true,
      executionPlan: ['revoke-tokens', 'finish-active'] } }),
  updateAuth: async () => calls.push('auth'), revokeTokens: async () => calls.push('revoke'),
  finish: async () => calls.push('finish') });
  await assert.rejects(crossAction({ auth: {}, data: {}, action: 'assign-role' }), /mismatch/);
  assert.deepEqual(calls, []);
});

test('trusted audit is bounded masked and excludes secret-bearing input', () => {
  const audit = workflow.auditRecord({ actor, targetProfile: { email: 'person@example.invalid' }, request: request(),
    oldRole: 'employee', newRole: 'foreman', oldState: 'active', newState: 'active' });
  assert.equal(audit.targetEmailMasked, 'pe***@example.invalid');
  assert.equal(JSON.stringify(audit).includes('person@example.invalid'), false);
  for (const forbidden of ['password', 'token', 'url', 'secret']) assert.equal(Object.hasOwn(audit, forbidden), false);
});

test('backend exposes separate trusted role disable and re-enable actions', () => {
  const monolith = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  const backend = fs.readFileSync(new URL('../functions-account-admin/index.js', import.meta.url), 'utf8');
  const adapter = fs.readFileSync(new URL('../functions-account-admin/account-admin-transaction-adapter.js', import.meta.url), 'utf8');
  const exported = ['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1'];
  for (const name of exported) {
    assert.match(backend, new RegExp(`exports\\.${name} = onCall`));
    assert.doesNotMatch(monolith, new RegExp(`exports\\.${name}\\s*=`));
  }
  assert.deepEqual([...backend.matchAll(/exports\.([A-Za-z0-9_]+)\s*=/g)].map(match => match[1]).sort(), [...exported].sort());
  assert.match(backend, /PAL_ACCOUNT_ADMIN_SERVICE_ACCOUNT/);
  assert.match(backend, /defineString\('PAL_ACCOUNT_ADMIN_SERVICE_ACCOUNT'\)/);
  assert.doesNotMatch(backend, /process\.env\.PAL_ACCOUNT_ADMIN_SERVICE_ACCOUNT/);
  assert.equal((backend.match(/serviceAccount: ACCOUNT_ADMIN_SERVICE_ACCOUNT/g) || []).length, 4);
  assert.match(backend, /updateAuth: \(uid, update\) => \{ observability\.setStage\(context, 'auth-update'\); return admin\.auth\(\)\.updateUser\(uid, update\); \}/);
  assert.match(backend, /createAccountAdminCoordinator/);
  assert.match(backend, /admin\.auth\(\)\.revokeRefreshTokens/);
  assert.match(adapter, /accountAdminAudit/);
  assert.match(adapter, /accountAdminOperations/);
  assert.match(adapter, /transaction\.get\(actorRef\)/);
  assert.match(adapter, /freshActorProfile/);
  assert.match(backend, /createPrivilegedAuthPolicy/);
  assert.match(backend, /privilegedAuth\.requireAdminAuthority\(request\)/);
  assert.match(backend, /privilegedAuth\.requireFreshMfa\(request\)/);
  assert.match(backend, /exports\.getMyPendingAccountOperationV1 = onCall/);
  assert.match(backend, /createAccountAdminCoordinator/);
  assert.match(adapter, /pendingProfileUpdate\(request\.action, lock, oldRole\)/);
  assert.match(adapter, /finalProfileUpdate\(request\.action, prepared\.newRole\)/);
  for (const forbidden of ['defineSecret', 'RESEND_API_KEY', 'OPENAI_API_KEY', 'TWILIO_', 'onSchedule', 'onRequest', 'qrcode', 'resend']) {
    assert.equal(backend.toLowerCase().includes(forbidden.toLowerCase()), false, `dedicated backend contains ${forbidden}`);
  }
});

test('browser cannot write security fields grants audit or operation state', () => {
  const rules = fs.readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8');
  const client = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
  const retryStore = fs.readFileSync(new URL('../assets/js/account-admin-retry.js', import.meta.url), 'utf8');
  assert.match(rules, /match \/userAccessGrants\/\{emailId\}[\s\S]*allow create, update, delete: if false/);
  assert.match(rules, /match \/accountAdminOperations\/\{operationId\}[\s\S]*allow read, write: if false/);
  assert.match(rules, /match \/accountAdminAudit\/\{eventId\}[\s\S]*allow read, write: if false/);
  assert.doesNotMatch(rules, /allow update: if signedIn\(\) && \(\s*isAdmin\(\)/);
  const accessBlock = client.slice(client.indexOf('async function saveEmailAccessGrant()'), client.indexOf('//  EMPLOYEES / CERTIFICATIONS'));
  assert.doesNotMatch(accessBlock, /setDoc\(doc\(db, 'userAccessGrants'/);
  assert.doesNotMatch(accessBlock, /setDoc\(doc\(db, 'users'/);
  assert.match(accessBlock, /assignUserRoleV1Callable/);
  assert.match(accessBlock, /disableUserAccountV1Callable/);
  assert.match(accessBlock, /reenableUserAccountV1Callable/);
  assert.match(retryStore, /pal\.account-admin\.retry\.v1/);
  assert.match(client, /crypto\.subtle\.digest\('SHA-256'/);
  assert.match(retryStore, /ACCOUNT_ADMIN_RETRY_TTL_MS = 7 \* 24 \* 60 \* 60 \* 1000/);
  assert.match(retryStore, /storage\.removeItem\(storageKey\)/);
  assert.doesNotMatch(retryStore, /storage\.setItem\([^\n]*reason/);
});

test('transaction emulator is pinned to exact demo project and loopback endpoint', () => {
  const emulator = fs.readFileSync(new URL('./security-emulator/package7-account-transactions.emulator.test.mjs', import.meta.url), 'utf8');
  assert.match(emulator, /const reviewedEmulatorHost = '127\.0\.0\.1:8085'/);
  assert.match(emulator, /const projectId = 'demo-pal-package7-account-transactions'/);
  assert.match(emulator, /configuredEmulatorHost !== reviewedEmulatorHost/);
});
