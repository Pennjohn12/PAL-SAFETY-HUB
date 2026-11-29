import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { createPrivilegedAuthPolicy } = require('../functions-employee-link/privileged-auth-policy.js');
const { createEmployeeLinkProductionBinding } = require('../functions-employee-link/employee-link-production-binding.js');

const NOW = 2_000_000_000;
const request = (overrides = {}) => ({ auth: { uid: 'admin-1', token: {
  email: 'admin@example.invalid', email_verified: true, auth_time: NOW - 60, iat: NOW - 30,
  firebase: { sign_in_second_factor: 'totp', second_factor_identifier: 'factor-1' },
  ...overrides
} } });
const profile = (overrides = {}) => ({ uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
  disabled: false, accountState: 'active', ...overrides });
const user = (overrides = {}) => ({ uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
  tokensValidAfterTime: new Date((NOW - 600) * 1000).toISOString(),
  multiFactor: { enrolledFactors: [{ uid: 'factor-1', factorId: 'totp' }] }, ...overrides });

function fixture({ profileValue = profile(), userValue = user(), freshMfaSeconds = 300 } = {}) {
  const calls = [];
  const policy = createPrivilegedAuthPolicy({ freshMfaSeconds, nowSeconds: () => NOW,
    readProfile: async uid => { calls.push(['profile', uid]); return profileValue; },
    authApi: { getUser: async uid => { calls.push(['user', uid]); return userValue; } } });
  return { calls, policy };
}

test('accepts a current active Admin with matching enrolled second factor and fresh auth_time', async () => {
  const f = fixture();
  const evidence = await f.policy.requireFreshMfa(request());
  assert.deepEqual(evidence, { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', factorType: 'totp',
    factorUid: 'factor-1', authTime: NOW - 60, ageSeconds: 60 });
  assert.equal((await f.policy.requireAdminAuthority(request())).role, 'admin');
});

test('shared request verification reads the profile and Auth user only once', async () => {
  const f = fixture();
  const sameRequest = request();
  await f.policy.requireAdminAuthority(sameRequest);
  await f.policy.requireFreshMfa(sameRequest);
  assert.deepEqual(f.calls, [['profile', 'admin-1'], ['user', 'admin-1']]);
});

test('concurrent checks share the same in-flight profile and Auth reads', async () => {
  const f = fixture();
  const sameRequest = request();
  await Promise.all([f.policy.requireAdminAuthority(sameRequest), f.policy.requireFreshMfa(sameRequest),
    f.policy.requirePrivilegedActor(sameRequest)]);
  assert.deepEqual(f.calls, [['profile', 'admin-1'], ['user', 'admin-1']]);
});

test('does not trust a token role and requires a current server-owned active profile', async () => {
  const malformedStates = [null, false, 0, '', ' ', [], {}];
  for (const profileValue of [null, profile({ uid: undefined }), profile({ role: 'employee', accessLevel: 'employee' }),
    profile({ role: 'admin', accessLevel: 'office' }), profile({ disabled: true }),
    profile({ accountState: 'role-change-pending' }), profile({ status: 'pending' }), profile({ uid: 'other' }),
    profile({ role: 'Admin', accessLevel: 'Admin' }), profile({ role: 'admin ', accessLevel: 'admin ' }),
    profile({ accessLevel: undefined }), profile({ disabled: 'false' }),
    ...[null,true,0,'','false',1,[],{}].map(value=>profile({disabled:value})),
    ...malformedStates.flatMap(value=>[profile({status:value}),profile({accountState:value})])]) {
    const f = fixture({ profileValue });
    await assert.rejects(f.policy.requireAdminAuthority(request({ admin: true, role: 'admin' })), /privileged|identity/);
  }
});

test('UID schema rejects path and control forms before every profile or Auth read', async () => {
  for (const uid of ['admin/other', '.', '..', 'admin\nother', 'admin other', 'admín', 'a'.repeat(129), '']) {
    const f = fixture();
    const badRequest = request();
    badRequest.auth.uid = uid;
    await assert.rejects(f.policy.requirePrivilegedActor(badRequest), /identity/);
    assert.deepEqual(f.calls, []);
  }
  const validUid = 'Admin:_-01';
  const f = fixture({ profileValue: profile({ uid: validUid }), userValue: user({ uid: validUid }) });
  const validRequest = request();
  validRequest.auth.uid = validUid;
  assert.equal((await f.policy.requirePrivilegedActor(validRequest)).uid, validUid);
});

test('requires one exact bounded canonical email across token, Auth and profile', async () => {
  const cases = [
    { token: { email: undefined } }, { token: { email: 'Admin@example.invalid' } },
    { token: { email: ' admin@example.invalid' } },
    { profileValue: profile({ email: undefined }) }, { profileValue: profile({ email: 'other@example.invalid' }) },
    { profileValue: profile({ email: 'Admin@example.invalid' }) }, { profileValue: profile({ email: 'admin@example.invalid ' }) },
    { userValue: user({ email: undefined }) }, { userValue: user({ email: 'other@example.invalid' }) },
    { userValue: user({ email: 'Admin@example.invalid' }) }, { userValue: user({ email: ' admin@example.invalid' }) }
  ];
  for (const item of cases) {
    const f = fixture({ profileValue: item.profileValue, userValue: item.userValue });
    await assert.rejects(f.policy.requireFreshMfa(request(item.token)), /identity/);
  }
});

test('Office is privileged but cannot satisfy the Admin authority dependency', async () => {
  const f = fixture({ profileValue: profile({ role: 'office', accessLevel: 'office' }) });
  assert.equal((await f.policy.requirePrivilegedActor(request())).role, 'office');
  await assert.rejects(f.policy.requireAdminAuthority(request()), /Admin/);
});

test('requires current enabled verified Auth state and rejects revoked sessions', async () => {
  for (const userValue of [user({ disabled: true }), user({ disabled: 'false' }), user({ disabled: undefined }),
    user({ emailVerified: false }), user({ uid: 'other' }),
    user({ tokensValidAfterTime: 'invalid' }),
    user({ tokensValidAfterTime: new Date((NOW - 59) * 1000).toISOString() })]) {
    await assert.rejects(fixture({ userValue }).policy.requireFreshMfa(request()), /Authentication|session/);
  }
  const exactBoundary = user({ tokensValidAfterTime: new Date((NOW - 60) * 1000).toISOString() });
  assert.equal((await fixture({ userValue: exactBoundary }).policy.requireFreshMfa(request())).ageSeconds, 60);
});

test('requires the token second-factor evidence to match a current enrollment', async () => {
  for (const tokenOverrides of [{ firebase: {} },
    { firebase: { sign_in_second_factor: 'totp', second_factor_identifier: 'other' } },
    { firebase: { sign_in_second_factor: 'phone', second_factor_identifier: 'factor-1' } }]) {
    await assert.rejects(fixture().policy.requireFreshMfa(request(tokenOverrides)), /multi-factor/);
  }
  await assert.rejects(fixture({ userValue: user({ multiFactor: { enrolledFactors: [] } }) })
    .policy.requireFreshMfa(request()), /enrollment/);
});

test('freshness uses auth_time rather than renewable token iat', async () => {
  const stale = request({ auth_time: NOW - 301, iat: NOW - 1 });
  await assert.rejects(fixture().policy.requireFreshMfa(stale), /Fresh multi-factor/);
  assert.equal((await fixture().policy.requireFreshMfa(request({ auth_time: NOW - 300 }))).ageSeconds, 300);
});

test('rejects malformed or future authentication chronology', async () => {
  for (const tokenOverrides of [{ auth_time: String(NOW - 1) }, { auth_time: -1 },
    { auth_time: NOW, iat: NOW - 1 }, { auth_time: NOW + 31, iat: NOW + 31 },
    { auth_time: NOW, iat: NOW + 31 }]) {
    await assert.rejects(fixture().policy.requireFreshMfa(request(tokenOverrides)), /time/);
  }
});

test('constructor rejects missing dependencies and unsafe freshness windows', () => {
  assert.throws(() => createPrivilegedAuthPolicy(), /dependencies/);
  for (const freshMfaSeconds of [59, 901, 300.5]) assert.throws(() => fixture({ freshMfaSeconds }), /window/);
});

test('denials expose bounded messages and never reflect token or profile values', async () => {
  const f = fixture({ profileValue: profile({ role: 'secret-role', accessLevel: 'secret-role' }) });
  await assert.rejects(f.policy.requireAdminAuthority(request({ secret: 'token-secret' })), error => {
    assert.equal(error.code, 'permission-denied');
    assert.doesNotMatch(error.message, /secret|admin-1|factor-1/);
    return true;
  });
});

test('profile Auth and time dependency failures are replaced with bounded messages and cached', async () => {
  for (const dependency of ['profile', 'user', 'time']) {
    let calls = 0;
    const secretFailure = () => { calls += 1; throw new Error('provider token=secret uid=admin-1'); };
    const policy = createPrivilegedAuthPolicy({
      readProfile: dependency === 'profile' ? secretFailure : async () => profile(),
      authApi: { getUser: dependency === 'user' ? secretFailure : async () => user() },
      nowSeconds: dependency === 'time' ? secretFailure : () => NOW
    });
    const sameRequest = request();
    const results = await Promise.allSettled([policy.requireAdminAuthority(sameRequest), policy.requireFreshMfa(sameRequest)]);
    for (const result of results) {
      assert.equal(result.status, 'rejected');
      assert.equal(result.reason.code, 'permission-denied');
      assert.doesNotMatch(result.reason.message, /secret|token|admin-1|provider/);
    }
    assert.equal(calls, 1);
  }
});

test('production binding performs one exact profile read and one Auth lookup for both P8 gates', async () => {
  const now = Math.floor(Date.now() / 1000);
  const paths = [];
  const authUids = [];
  const db = {
    doc: path => ({ get: async () => { paths.push(path); return { exists: true, data: () => ({
      uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin', disabled: false, accountState: 'active'
    }) }; } }),
    runTransaction: async () => { throw new Error('transaction must not run for MFA evidence'); }
  };
  const auth = { getUser: async uid => { authUids.push(uid); return {
    uid, email: 'admin@example.invalid', emailVerified: true, disabled: false,
    tokensValidAfterTime: new Date((now - 600) * 1000).toISOString(),
    multiFactor: { enrolledFactors: [{ uid: 'factor-1', factorId: 'totp' }] }
  }; } };
  const firestore = () => db;
  firestore.FieldValue = { serverTimestamp: () => 'unused' };
  const binding = createEmployeeLinkProductionBinding({ admin: { firestore, auth: () => auth } });
  const sameRequest = { auth: { uid: 'admin-1', token: { email: 'admin@example.invalid', email_verified: true,
    auth_time: now - 60, iat: now - 30,
    firebase: { sign_in_second_factor: 'totp', second_factor_identifier: 'factor-1' } } } };
  await binding.privilegedAuth.requireAdminAuthority(sameRequest);
  await binding.privilegedAuth.requireFreshMfa(sameRequest);
  assert.deepEqual(paths, ['users/admin-1']);
  assert.deepEqual(authUids, ['admin-1']);
  const malformedRequest = { ...sameRequest, auth: { ...sameRequest.auth, uid: 'admin-1/other' } };
  await assert.rejects(binding.privilegedAuth.requirePrivilegedActor(malformedRequest), /identity/);
  assert.deepEqual(paths, ['users/admin-1']);
  assert.deepEqual(authUids, ['admin-1']);
});

test('local wiring retains one policy instance, activation guard, and exactly seven exports', () => {
  const binding = fs.readFileSync(new URL('../functions-employee-link/employee-link-production-binding.js', import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions-employee-link/index.js', import.meta.url), 'utf8');
  const readProfile = binding.slice(binding.indexOf('const readProfile'), binding.indexOf('const store'));
  assert.match(readProfile, /db\.doc\(`users\/\$\{uid\}`\)\.get\(\)/);
  assert.doesNotMatch(readProfile, /\.collection\(|\.where\(|\.list\(|\.limit\(/);
  assert.equal((binding.match(/createPrivilegedAuthPolicy\(/g) || []).length, 1);
  for (const method of ['requirePrivilegedActor', 'requireAdminAuthority', 'requireFreshMfa']) {
    assert.match(index, new RegExp(`${method}: dependencies\\.privilegedAuth\\.${method}`));
  }
  assert.match(index, /requireDifferentApprover: dependencies\.requireDifferentApprover/);
  assert.match(index, /createGuardedDispatch/);
  assert.match(index, /PAL_EMPLOYEE_LINK_ACTIVATION_MODE/);
  assert.equal([...index.matchAll(/exports\.([A-Za-z0-9_]+)\s*=/g)].length, 7);
});
