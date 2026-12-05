import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('./security-emulator/package7-account-transactions.emulator.test.mjs',
  import.meta.url), 'utf8');

test('Package 9 account lifecycle emulator remains pinned to one demo project and loopback port', () => {
  assert.match(source, /const reviewedEmulatorHost = '127\.0\.0\.1:8085'/);
  assert.match(source, /const projectId = 'demo-pal-package7-account-transactions'/);
  assert.match(source, /configuredEmulatorHost !== reviewedEmulatorHost/);
  assert.match(source, /skip: !enabled/);
  assert.doesNotMatch(source, /gcloud|firebase deploy|pal-safety-hub-staging|pal-safety-hub\.web\.app|https:\/\//i);
  assert.doesNotMatch(source, /recursiveDelete|collection\('accountAdmin(?:Operations|Audit)'\)\.get\(\)/);
});

test('prepared emulator matrix binds actual coordinator adapter and fail-closed rows', () => {
  assert.match(source, /createAccountAdminTransactionAdapter/);
  assert.match(source, /createAccountAdminCoordinator/);
  for (const evidence of ['role-change-pending', 'target MFA', 'accountAdminLock', 'result.secret',
    'other-admin', 'audit conflict', 'Promise.allSettled', 'synthetic transaction abort',
    'PAL_P9_EMULATOR_PREPARE_ABORT', 'PAL_P9_EMULATOR_FINISH_ABORT']) assert.ok(source.includes(evidence), evidence);
  assert.match(source, /assert\.deepEqual\(calls, completedCalls\)/);
  assert.match(source, /accountAdminAudit/);
  assert.match(source, /accountAdminOperations/);
  assert.match(source, /exactManifest/);
  assert.match(source, /requireExactAbsence/);
  assert.match(source, /deleteExactManifest/);
});
