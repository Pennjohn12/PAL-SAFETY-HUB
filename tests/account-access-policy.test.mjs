import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const policy = require('../functions/account-access-policy.js');
const accountAdminPolicy = require('../functions-account-admin/account-access-policy.js');

test('self-registration is always an unverified Employee profile', () => {
  assert.deepEqual(policy.registrationProfile({ uid: 'synthetic-1', email: ' PAL.TEST@EXAMPLE.COM ', name: ' Test User ' }), {
    uid: 'synthetic-1', email: 'pal.test@example.com', name: 'Test User',
    role: 'employee', accessLevel: 'employee', admin: false, isAdmin: false,
    disabled: false, registrationProvenance: 'self-service-v1'
  });
});

test('disabled profiles never retain active Admin authority', () => {
  assert.equal(policy.isActiveAdmin({ role: 'admin', admin: true, disabled: true }), false);
  assert.equal(policy.isActiveAdmin({ role: 'disabled', isAdmin: true }), false);
  assert.equal(policy.isActiveAdmin({ role: 'admin', admin: true, disabled: false, accountState: 'disabled' }), false);
  assert.equal(policy.isActiveAdmin({ role: 'admin', admin: true, disabled: false, accountState: 'role-change-pending' }), false);
  assert.equal(policy.isActiveAdmin({ role: 'admin', admin: true, disabled: false, status: 'pending' }), false);
  assert.equal(policy.isActiveAdmin({ role: 'admin', admin: true, disabled: false }), true);
  for (const candidate of [null, 0, '', 'false']) {
    for (const current of [policy, accountAdminPolicy]) {
      assert.equal(current.isActiveAdmin({ role: 'admin', admin: true, disabled: candidate }), false);
      assert.equal(current.isActiveAdmin({ role: 'admin', admin: true, status: candidate }), false);
      assert.equal(current.isActiveAdmin({ role: 'admin', admin: true, accountState: candidate }), false);
    }
  }
  for (const current of [policy, accountAdminPolicy]) {
    assert.equal(current.isActiveAdmin({ role: 'admin', admin: true }), true);
    assert.equal(current.isActiveAdmin({ role: 'admin', admin: true, disabled: false,
      status: 'active', accountState: 'active' }), true);
    assert.equal(current.isActiveAdmin({ role: 'office', accessLevel: 'admin', admin: true }), false);
    assert.equal(current.isActiveAdmin({ role: 'admin', accessLevel: 'office', admin: true }), false);
    for (const malformed of [['admin'], { value: 'admin' }, 1, true, null]) {
      assert.equal(current.isActiveAdmin({ role: malformed, admin: true }), false);
      assert.equal(current.isActiveAdmin({ accessLevel: malformed, admin: true }), false);
    }
  }
});

test('role administration rejects self-change and unsupported fallback roles', () => {
  const admin = { role: 'admin', admin: true, disabled: false };
  const base = { actorAuth: { emailVerified: true }, actorProfile: admin, actorUid: 'a',
    targetProfile: { role: 'employee', disabled: false }, targetUid: 'b', activeAdminCount: 2,
    reason: 'Approved PAL role assignment', idempotencyKey: 'PAL_ROLE_1234567890' };
  assert.equal(policy.mayAdministerRole({ ...base, targetUid: 'a', nextRole: 'employee' }), false);
  assert.equal(policy.mayAdministerRole({ ...base, nextRole: 'owner' }), false);
  assert.equal(policy.mayAdministerRole({ ...base, nextRole: 'disabled' }), false);
  assert.equal(policy.mayAdministerRole({ ...base, nextRole: 'foreman' }), true);
  assert.throws(() => policy.rolePayload('unexpected'), /Unsupported/);
  assert.throws(() => policy.rolePayload('disabled'), /Unsupported/);
});

test('role administration requires verified active Admin context and protects the final Admin', () => {
  const base = { actorAuth: { emailVerified: true }, actorProfile: { role: 'admin' }, actorUid: 'a',
    targetProfile: { role: 'admin', disabled: false }, targetUid: 'b', nextRole: 'office',
    activeAdminCount: 2, reason: 'Approved Admin transition', idempotencyKey: 'PAL_ROLE_1234567890' };
  assert.equal(policy.mayAdministerRole(base), true);
  assert.equal(policy.mayAdministerRole({ ...base, actorAuth: { emailVerified: false } }), false);
  assert.equal(policy.mayAdministerRole({ ...base, actorProfile: { role: 'admin', disabled: true } }), false);
  assert.equal(policy.mayAdministerRole({ ...base, activeAdminCount: 1 }), false);
  assert.equal(policy.mayAdministerRole({ ...base, reason: '' }), false);
  assert.equal(policy.mayAdministerRole({ ...base, idempotencyKey: 'short' }), false);
});

test('client rules allow only Employee self-registration and reject disabled authorization', () => {
  const firestore = fs.readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8');
  const storage = fs.readFileSync(new URL('../storage.rules', import.meta.url), 'utf8');
  assert.match(firestore, /request\.resource\.data\.role == 'employee'/);
  assert.match(firestore, /request\.resource\.data\.accessLevel == 'employee'/);
  assert.doesNotMatch(firestore, /request\.resource\.data\.role in \['employee', 'foreman', 'supervisor'\]/);
  assert.match(firestore, /request\.resource\.data\.keys\(\)\.hasOnly/);
  assert.match(firestore, /request\.resource\.data\.email == userEmail\(\)/);
  assert.match(firestore, /request\.resource\.data\.registrationProvenance == 'self-service-v1'/);
  assert.doesNotMatch(firestore, /'environment', 'synthetic'/);
  for (const rules of [firestore, storage]) {
    assert.match(rules, /function activeProfile\(\)/);
    assert.match(rules, /request\.auth\.token\.email_verified == true/);
    assert.match(rules, /!\('disabled' in profile\(\)\) \|\| profile\(\)\.disabled == false/);
    assert.match(rules, /!\('status' in profile\(\)\) \|\| profile\(\)\.status == 'active'/);
    assert.match(rules, /!\('accountState' in profile\(\)\) \|\| profile\(\)\.accountState == 'active'/);
  }
  assert.match(firestore, /exists\(\/databases\/\$\(database\)\/documents\/users\/\$\(request\.auth\.uid\)\)/);
  assert.match(storage, /firestore\.exists\(\/databases\/\(default\)\/documents\/users\/\$\(request\.auth\.uid\)\)/);
});

test('registration UI has no privileged role selector or client grant application', () => {
  const client = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
  const registration = client.slice(client.indexOf('async function doRegister()'), client.indexOf('async function doLogout()'));
  assert.match(client, /id="reg-role" value="Employee \/ Intake Only" readonly/);
  assert.doesNotMatch(registration, /loadEmailAccessGrant/);
  assert.doesNotMatch(registration, /adminRole|requestedRole|grantedPayload/);
  assert.match(registration, /registrationProvenance: 'self-service-v1'/);
  assert.doesNotMatch(registration, /environment: 'staging'|synthetic: true/);
  assert.match(registration, /sendEmailVerification\(cred\.user\)/);
  assert.match(registration, /Your PAL account was created, but the verification email was not sent/);
  assert.match(client, /window\.resendVerificationEmail/);
  assert.match(client, /verificationResendAvailableAt = Date\.now\(\) \+ 60000/);
  assert.match(client, /await reload\(currentUser\)/);
  assert.match(client, /await getIdToken\(currentUser, true\)/);
});

test('disabled profiles are rejected by backend entry points before protected work', () => {
  const backend = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.match(backend, /function requireActiveProfile/);
  assert.match(backend, /async function requireVerifiedActiveProfile/);
  assert.match(backend, /auth\.token\?\.email_verified !== true/);
  assert.match(backend, /const profile = await requireVerifiedActiveProfile\(request\.auth/);
  assert.match(backend, /if \(profileDisabled\(profile\)\) return false;/);
});

test('Package 7 emulator is hard-pinned to a non-live Firebase demo project', () => {
  const emulator = fs.readFileSync(new URL('./security-emulator/package7-rules.emulator.test.mjs', import.meta.url), 'utf8');
  assert.match(emulator, /const projectId = 'demo-pal-package7-rules-emulator'/);
  assert.match(emulator, /projectId\.startsWith\('demo-'\)/);
  assert.doesNotMatch(emulator, /const projectId = 'pal-safety-hub(?:-staging)?'/);
});
