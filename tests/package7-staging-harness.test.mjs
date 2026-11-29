import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('../tools/package7-staging-synthetic.mjs', import.meta.url), 'utf8');

test('Package 7 harness is hard-pinned and requires explicit confirmation', () => {
  assert.match(source, /const PROJECT = 'pal-safety-hub-staging'/);
  assert.match(source, /--confirm-package7-staging-synthetic/);
  assert.match(source, /PAL-SYNTHETIC-P7-STAGING-/);
  assert.match(source, /@example\.invalid/);
});

test('Package 7 harness requires the exact preserved user baseline before creation', () => {
  const countAt = source.indexOf('const initialCount = await countUsers()');
  const createAt = source.indexOf("await createUser('admin-one'");
  assert.ok(countAt > 0 && createAt > countAt);
  assert.match(source, /EXPECTED_BASELINE_USER_COUNT = 9/);
  assert.match(source, /requireExactBaselineCount\(initialCount, EXPECTED_BASELINE_USER_COUNT\)/);
  assert.match(source, /requireExactBaselineCount\(finalCount, EXPECTED_BASELINE_USER_COUNT\)/);
  assert.match(source, /runAggregationQuery/);
  assert.doesNotMatch(source, /collectionId:\s*'users'[\s\S]{0,200}select/);
});

test('Package 7 harness never lists or opens pre-existing baseline profiles', () => {
  assert.doesNotMatch(source, /listUsers|accounts:query|collectionId:\s*'users'[\s\S]{0,160}(?:select|where)|documents\/users\?(?:pageSize|mask)/);
  assert.match(source, /PAL-SYNTHETIC-P7-STAGING-/);
  assert.match(source, /currentDocument\.exists=false/);
});

test('Auth Admin REST calls exclusively use one stdin-supplied in-memory token', () => {
  assert.match(source, /AUTH_ADMIN_TOKEN = fs\.readFileSync\(0, 'utf8'\)\.trim\(\)/);
  assert.match(source, /Missing or malformed in-memory Auth Admin token/);
  assert.doesNotMatch(source, /--impersonate-service-account|gcloud auth print-access-token/);
  const authAdminBlocks = [...source.matchAll(/identitytoolkit\.googleapis\.com\/v1\/projects\/\$\{PROJECT\}[\s\S]{0,260}/g)];
  assert.ok(authAdminBlocks.length >= 5);
  for (const block of authAdminBlocks) assert.match(block[0], /authAdminToken\(\)/);
  for (const block of [...source.matchAll(/firestore\.googleapis\.com[\s\S]{0,260}/g)]) assert.doesNotMatch(block[0], /authAdminToken\(\)/);
});

test('Package 7 harness uses create-only documents and exact cleanup', () => {
  assert.match(source, /currentDocument\.exists=false/);
  assert.match(source, /finally\s*\{\s*await cleanup\(\)/);
  assert.match(source, /accounts:lookup/);
  assert.match(source, /final user baseline mismatch/);
  assert.doesNotMatch(source, /accounts:query|listUsers|listDocuments|\.list\(/);
});

test('Package 7 harness bounds callable and credential output', () => {
  for (const name of ['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1']) assert.match(source, new RegExp(name));
  assert.doesNotMatch(source, /console\.(?:log|error)\([^\n]*(?:password|idToken|refreshToken)/);
  assert.match(source, /user\.password = ''; user\.idToken = ''; user\.refreshToken = ''/);
  assert.match(source, /Callable \$\{safe\.callable\}\/\$\{safe\.stage\}\/\$\{safe\.substage\}\/\$\{safe\.http\}\/\$\{safe\.status\}\/\$\{safe\.correlationId\}/);
  assert.match(source, /harnessPolicy\.boundedCallableFailure/);
  assert.match(source, /body\?\.error\?\.details/);
});

test('Package 7 harness binds seeded recovery without lock takeover', () => {
  assert.match(source, /seedAndRecover\(admin1, admin2, recoveryTarget\)/);
  assert.match(source, /requestFingerprint\(admin1\.uid, normalized\)/);
  assert.match(source, /pendingProfileUpdate\('assign-role', lock, 'employee'\)/);
  assert.match(source, /recovery-takeover/);
  assert.match(source, /accountAdminRecoveryAudit/);
});

test('Package 7 harness verifies disabled token behavior and retained audit redaction', () => {
  assert.match(source, /assertRefreshDenied\(employee\)/);
  assert.match(source, /assertSignInDenied\(employee\)/);
  assert.match(source, /validateRetainedAudit\(\)/);
  assert.match(source, /targetEmailMasked/);
});

test('Package 7 harness preflights infrastructure before credentials and covers ambiguous creation', () => {
  assert.ok(source.indexOf('await preflightInfrastructure()') < source.indexOf('await createUser('));
  assert.match(source, /EXPECTED_INVENTORY_SHA/);
  assert.match(source, /0b83104f8c2be9703fba0c67b50cf5770d0e78fa12c7137f14e2133d412c1864/);
  assert.match(source, /43c7400914a93c5e092054fb1e4b049968cccadd/);
  assert.match(source, /expectDenied\('unverified-target', 400, 'FAILED_PRECONDITION'/);
  assert.match(source, /EXPECTED_HOSTING_SHA/);
  assert.match(source, /lookupUserByEmail\(email\)/);
  assert.match(source, /Ambiguous Auth create adopted for exact cleanup/);
  assert.match(source, /Ambiguous document create adopted for exact cleanup/);
});

test('Package 7 harness covers protected collections lock conflict and pending profile denial', () => {
  for (const collection of ['accountAdminOperations', 'accountAdminAudit', 'accountAdminRecoveryAudit', 'userAccessGrants']) {
    assert.match(source, new RegExp(collection));
  }
  assert.match(source, /different-key-lock-conflict/);
  assert.match(source, /pendingProfileAccessDenied\(target\)/);
  assert.match(source, /Date\.now\(\) \+ 30000/);
});
