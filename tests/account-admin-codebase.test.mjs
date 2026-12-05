import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = relative => fs.readFileSync(new URL(relative, import.meta.url));
const text = relative => read(relative).toString('utf8');
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');

test('dedicated account-admin helpers are byte-identical to reviewed canonical sources', () => {
  for (const name of ['account-access-policy.js', 'account-admin-workflow.js', 'account-admin-transaction-adapter.js',
    'privileged-role-lifecycle-policy.js']) {
    const canonical = read(`../functions/${name}`);
    const packaged = read(`../functions-account-admin/${name}`);
    assert.equal(sha256(packaged), sha256(canonical), `${name} provenance mismatch`);
  }
});

test('Package 9 privileged verifier copy is byte-identical to the reviewed employee-link source', () => {
  assert.equal(sha256(read('../functions-account-admin/privileged-auth-policy.js')),
    sha256(read('../functions-employee-link/privileged-auth-policy.js')));
});

test('dedicated account-admin codebase contains only four callables and no unrelated secret surface', () => {
  const index = text('../functions-account-admin/index.js');
  const adapter = text('../functions-account-admin/account-admin-transaction-adapter.js');
  const names = [...index.matchAll(/exports\.([A-Za-z0-9_]+)\s*=/g)].map(match => match[1]).sort();
  assert.deepEqual(names, ['assignUserRoleV1', 'disableUserAccountV1', 'getMyPendingAccountOperationV1', 'reenableUserAccountV1']);
  for (const forbidden of ['defineSecret', 'RESEND_API_KEY', 'OPENAI_API_KEY', 'TWILIO_', 'onSchedule', 'onRequest', 'resend', 'qrcode', 'scanner', 'vault']) {
    assert.equal(index.toLowerCase().includes(forbidden.toLowerCase()), false, `found forbidden ${forbidden}`);
  }
  assert.equal((index.match(/createPrivilegedAuthPolicy\(/g) || []).length, 1);
  assert.match(index, /requireAdminAuthority\(request\)/);
  assert.match(index, /requireFreshMfa\(request\)/);
  assert.match(adapter, /authorizePrivilegedRoleLifecycle/);
  assert.match(adapter, /currentEnrollments\(targetAuth\)/);
  assert.doesNotMatch(adapter, /phoneNumber|displayName/);
});

test('account-admin failures log only fixed stage and correlation metadata', () => {
  const index = text('../functions-account-admin/index.js');
  const helper = text('../functions-account-admin/account-admin-observability.js');
  assert.match(helper, /const CALLABLE_BY_ACTION = Object\.freeze/);
  assert.match(helper, /new Set\(\['authorize', 'prepare', 'auth-update', 'token-revoke', 'finish', 'recovery'\]\)/);
  assert.match(helper, /prepare-existing-operation/);
  assert.match(helper, /prepare-target-auth/);
  assert.match(helper, /prepare-transaction-read/);
  assert.match(helper, /prepare-policy/);
  assert.match(helper, /prepare-commit/);
  assert.match(helper, /correlationId: crypto\.randomUUID\(\)/);
  assert.match(helper, /4\[0-9a-f\]\{3\}-\[89ab\]/);
  assert.match(index, /console\.error\('Account administration operation failed', safe\)/);
  assert.match(index, /new HttpsError\('unavailable',[\s\S]{0,220}safe\)/);
  for (const forbidden of ['uid:', 'email:', 'reason:', 'token:', 'payload:', 'request.data']) {
    const logBlock = index.slice(index.indexOf('const safe = observability.safeDetails'),
      index.indexOf("console.error('Account administration operation failed") + 200);
    assert.doesNotMatch(logBlock, new RegExp(forbidden.replace('.', '\\.'), 'i'));
  }
});

test('dedicated config package and environment are minimal and exact', () => {
  const config = JSON.parse(text('../firebase.account-admin.staging.json'));
  assert.deepEqual(config.functions.map(({ source, codebase }) => ({ source, codebase })), [
    { source: 'functions-account-admin', codebase: 'account-admin-v1' }
  ]);
  const manifest = JSON.parse(text('../functions-account-admin/package.json'));
  assert.deepEqual(Object.keys(manifest.dependencies).sort(), ['@google-cloud/functions-framework', 'firebase-admin', 'firebase-functions']);
  assert.equal(manifest.dependencies['@google-cloud/functions-framework'], '5.0.5');
  assert.equal(manifest.engines.node, '22');
  const env = text('../functions-account-admin/.env.pal-safety-hub-staging').trim().split(/\r?\n/);
  assert.deepEqual(env, ['PAL_ACCOUNT_ADMIN_SERVICE_ACCOUNT=pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com']);
  assert.doesNotMatch(env[0], /secret|token|password|key/i);
});

test('monolithic codebase no longer owns Package 7 callable names', () => {
  const monolith = text('../functions/index.js');
  for (const name of ['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1']) {
    assert.doesNotMatch(monolith, new RegExp(`exports\\.${name}\\s*=`));
  }
});

test('Package 7 deployment and rollback are pinned to literal Staging project', () => {
  const proposal = text('../PAL_CONTROL/PACKAGE_7_STAGING_PROPOSAL.md');
  assert.match(proposal, /firebase deploy --project pal-safety-hub-staging --config firebase\.account-admin\.staging\.json --only functions:account-admin-v1/);
  assert.match(proposal, /firebase functions:list --project pal-safety-hub-staging/);
  assert.match(proposal, /firebase functions:delete assignUserRoleV1 --region us-central1 --project pal-safety-hub-staging --force/);
  assert.doesNotMatch(proposal, /firebase deploy --config firebase\.account-admin\.staging\.json/);
});
