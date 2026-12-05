import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { authorizePrivilegedRoleLifecycle } = require('../functions-account-admin/privileged-role-lifecycle-policy.js');
const opId = 'a'.repeat(64);
const factor = (overrides = {}) => ({ uid: 'factor-1', factorId: 'totp', ...overrides });
const actor = (overrides = {}) => ({ uid: 'admin-1', role: 'admin', accessLevel: 'admin', accountState: 'active',
  profileDisabled: false, authUid: 'admin-1', authDisabled: false, emailVerified: true, authAgeSeconds: 60,
  sessionRevoked: false, sessionFactor: factor(), currentEnrollments: [factor()], ...overrides });
const target = (overrides = {}) => ({ uid: 'target-1', authUid: 'target-1', currentRole: 'employee',
  accountState: 'active', profileDisabled: false, authDisabled: false, emailVerified: true,
  currentEnrollments: [], operationLock: null, ...overrides });
const input = (overrides = {}) => ({ mode: 'new', action: 'assign-role', actor: actor(), target: target(),
  nextRole: 'foreman', otherActiveAdminCount: 1, operation: null, ...overrides });
const operation = (overrides = {}) => ({ operationId: opId, actorUid: 'admin-1', targetUid: 'target-1',
  action: 'disable', nextRole: '', status: 'pending', operationVersion: 2, revokeRequired: true, ...overrides });
const denied = error => {
  assert.equal(error.code, 'permission-denied');
  assert.equal(error.message, 'Privileged account change denied.');
  return true;
};

test('all lifecycle actions require one current Admin with fresh matching MFA', () => {
  for (const candidate of [input(), input({ action: 'disable', nextRole: '' }),
    input({ action: 'reenable', nextRole: 'employee', target: target({ accountState: 'disabled',
      profileDisabled: true, authDisabled: true }) })]) {
    assert.equal(authorizePrivilegedRoleLifecycle(candidate).allowed, true);
  }
  for (const changed of [{ role: 'office' }, { authAgeSeconds: 301 }, { authDisabled: true },
    { sessionRevoked: true }, { accountState: 'disabled' }]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(input({ actor: actor(changed) })), denied);
  }
});

test('factor removal after issuance and factor mismatch fail closed', () => {
  for (const changed of [{ currentEnrollments: [] }, { currentEnrollments: [factor({ uid: 'factor-2' })] },
    { currentEnrollments: [factor({ factorId: 'phone' })] },
    { currentEnrollments: [factor(), factor({ factorId: 'phone' })] },
    { sessionFactor: factor({ factorId: 'webauthn' }) }]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(input({ actor: actor(changed) })), denied);
  }
  assert.equal(authorizePrivilegedRoleLifecycle(input({ actor: actor({ currentEnrollments: [factor(),
    factor({ uid: 'factor-2' })] }) })).allowed, true);
});

test('token role claims and malformed evidence are rejected as unsupported fields', () => {
  for (const changed of [{ tokenRole: 'admin' }, { uid: '../admin' }, { emailVerified: 'true' },
    { currentEnrollments: [factor(), factor()] }]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(input({ actor: actor(changed) })), denied);
  }
});

test('promotion to Admin or Office requires target verified enabled supported enrollment', () => {
  for (const nextRole of ['admin', 'office']) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(input({ nextRole })), denied);
    const result = authorizePrivilegedRoleLifecycle(input({ nextRole,
      target: target({ currentEnrollments: [factor({ factorId: 'phone' })] }) }));
    assert.equal(result.targetMfaRequired, true);
  }
  for (const changed of [{ emailVerified: false }, { authDisabled: true },
    { currentEnrollments: [factor({ factorId: 'webauthn' })] },
    { currentEnrollments: [factor(), factor({ factorId: 'phone' })] }]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(input({ nextRole: 'admin', target: target(changed) })), denied);
  }
  assert.equal(authorizePrivilegedRoleLifecycle(input({ nextRole: 'admin', target: target({
    currentEnrollments: [factor(), factor({ uid: 'factor-2' })] }) })).allowed, true);
});

test('demotion and disable preserve the final active Admin invariant', () => {
  const adminTarget = target({ currentRole: 'admin' });
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ target: adminTarget,
    nextRole: 'office', otherActiveAdminCount: 0 })), denied);
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ action: 'disable', nextRole: '',
    target: adminTarget, otherActiveAdminCount: 0 })), denied);
  assert.equal(authorizePrivilegedRoleLifecycle(input({ target: { ...adminTarget, currentEnrollments: [factor()] },
    nextRole: 'office', otherActiveAdminCount: 1 })).allowed, true);
});

test('self change no-op role assignment and concurrent lock are denied', () => {
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ target: target({ uid: 'admin-1', authUid: 'admin-1' }) })), denied);
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ nextRole: 'employee' })), denied);
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ target: target({
    operationLock: { operationId: opId, version: 1 } }) })), denied);
});

test('new actions return profile-deny then Auth and revocation ordering', () => {
  assert.deepEqual(authorizePrivilegedRoleLifecycle(input()).steps,
    ['deny-profile', 'revoke-tokens', 'finish-active']);
  assert.deepEqual(authorizePrivilegedRoleLifecycle(input({ action: 'disable', nextRole: '' })).steps,
    ['deny-profile', 'disable-auth', 'revoke-tokens', 'finish-disabled']);
  assert.deepEqual(authorizePrivilegedRoleLifecycle(input({ action: 'reenable', nextRole: 'employee',
    target: target({ accountState: 'disabled', profileDisabled: true, authDisabled: true }) })).steps,
    ['keep-profile-denied', 'enable-auth', 'revoke-tokens', 'finish-active']);
});

test('pending disable recovery handles partial Auth application and always revokes before finish', () => {
  const pending = overrides => input({ mode: 'recovery', action: 'disable', nextRole: '', operation: operation(),
    target: target({ accountState: 'disable-pending', profileDisabled: true,
      operationLock: { operationId: opId, version: 2 }, ...overrides }) });
  assert.deepEqual(authorizePrivilegedRoleLifecycle(pending({ authDisabled: false })).steps,
    ['disable-auth', 'revoke-tokens', 'finish-disabled']);
  assert.deepEqual(authorizePrivilegedRoleLifecycle(pending({ authDisabled: true })).steps,
    ['revoke-tokens', 'finish-disabled']);
});

test('pending re-enable recovery retains profile denial through partial Auth application', () => {
  const pending = overrides => input({ mode: 'recovery', action: 'reenable', nextRole: 'employee',
    operation: operation({ action: 'reenable', nextRole: 'employee' }), target: target({ accountState: 'reenable-pending',
      profileDisabled: true, operationLock: { operationId: opId, version: 2 }, ...overrides }) });
  assert.deepEqual(authorizePrivilegedRoleLifecycle(pending({ authDisabled: true })).steps,
    ['enable-auth', 'revoke-tokens', 'finish-active']);
  assert.deepEqual(authorizePrivilegedRoleLifecycle(pending({ authDisabled: false })).steps,
    ['revoke-tokens', 'finish-active']);
});

test('recovery binds actor target action role lock version and pending state exactly', () => {
  const base = input({ mode: 'recovery', action: 'disable', nextRole: '', operation: operation(),
    target: target({ accountState: 'disable-pending', profileDisabled: true, authDisabled: true,
      operationLock: { operationId: opId, version: 2 } }) });
  assert.equal(authorizePrivilegedRoleLifecycle(base).allowed, true);
  for (const changed of [operation({ actorUid: 'admin-2' }), operation({ targetUid: 'target-2' }),
    operation({ action: 'assign-role', nextRole: 'foreman' }), operation({ operationVersion: 3 }),
    operation({ revokeRequired: false })]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle({ ...base, operation: changed }), denied);
  }
});

test('completed replay performs no external Auth or revocation work', () => {
  const result = authorizePrivilegedRoleLifecycle(input({ mode: 'recovery', action: 'disable', nextRole: '',
    operation: operation({ status: 'complete' }), target: target({ accountState: 'disabled', profileDisabled: true,
      authDisabled: true }) }));
  assert.equal(result.code, 'COMPLETED_REPLAY');
  assert.equal(result.duplicate, true);
  assert.deepEqual(result.steps, []);
  assert.throws(() => authorizePrivilegedRoleLifecycle(input({ mode: 'recovery', action: 'disable', nextRole: '',
    operation: operation({ status: 'complete' }), target: target() })), denied);
});

test('legacy missing recovery provenance and malformed factor data return one fixed denial', () => {
  const secret = 'phone=+15555550123 uid=target-secret factor=factor-secret backend=internal';
  for (const bad of [input({ mode: 'recovery', operation: null }),
    input({ actor: actor({ currentEnrollments: [{ uid: secret, factorId: 'phone' }] }) }),
    input({ target: target({ authUid: 'other-target' }) })]) {
    assert.throws(() => authorizePrivilegedRoleLifecycle(bad), error => {
      denied(error); assert.doesNotMatch(error.message, /phone|target|factor|backend|internal/); return true;
    });
  }
});

test('pure candidate performs no I/O, list, search, Auth mutation or token revocation', () => {
  const source = fs.readFileSync(new URL('../functions-account-admin/privileged-role-lifecycle-policy.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /firebase|firestore|\.collection\(|\.doc\(|\.get\(|\.where\(|\.list\(|updateUser|revokeRefreshTokens|require\(/i);
});
