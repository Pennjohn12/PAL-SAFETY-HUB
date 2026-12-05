import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('../tools/package7-staging-impersonated-run.sh', import.meta.url), 'utf8');

test('impersonation wrapper pins exact project human identity SA and resource-scoped role', () => {
  assert.match(source, /PROJECT='pal-safety-hub-staging'/);
  assert.match(source, /HUMAN='user:jvpanettiere@gmail\.com'/);
  assert.match(source, /SA='pal-staging-account-admin@pal-safety-hub-staging\.iam\.gserviceaccount\.com'/);
  assert.match(source, /ROLE='roles\/iam\.serviceAccountTokenCreator'/);
  assert.match(source, /iam service-accounts add-iam-policy-binding/);
  assert.doesNotMatch(source, /projects add-iam-policy-binding|serviceAccountUser|keys create/);
});

test('impersonation wrapper verifies absence grants once and always removes exact binding', () => {
  assert.match(source, /if member_present "\$BEFORE"; then/);
  assert.match(source, /GRANT_ATTEMPTED=1[\s\S]{0,120}add-iam-policy-binding/);
  assert.match(source, /trap restore EXIT/);
  assert.match(source, /iam service-accounts remove-iam-policy-binding/);
  assert.match(source, /ROLLBACK_FAILED/);
  assert.match(source, /verify_zero_keys/);
  assert.match(source, /verify_runtime_roles/);
  assert.match(source, /canonical_policy/);
  assert.match(source, /"\$after_canon" != "\$BEFORE_CANON"/);
});

test('preflight failures preserve their status without entering IAM rollback', () => {
  assert.match(source, /MUTATION_STARTED=0/);
  assert.match(source, /if \[\[ "\$MUTATION_STARTED" == 1 \]\]; then[\s\S]{0,100}restore_iam_state/);
  assert.match(source, /rm -f -- "\$TMP_RESULT"[\s\S]{0,260}exit "\$original_status"/);
  assert.match(source, /if member_present "\$BEFORE"; then[\s\S]{0,180}MUTATION_STARTED=1[\s\S]{0,80}GRANT_ATTEMPTED=1[\s\S]{0,120}add-iam-policy-binding/);
});

test('ambiguous add attempts still execute complete restoration verification', () => {
  assert.match(source, /MUTATION_STARTED=1\s+GRANT_ATTEMPTED=1\s+EXPOSURE_DEADLINE=[^\n]+\s+run_before_deadline gcloud iam service-accounts add-iam-policy-binding/);
  assert.match(source, /if \[\[ "\$GRANT_ATTEMPTED" == 1 \]\]; then[\s\S]*remove-iam-policy-binding/);
  assert.match(source, /member_present "\$after"/);
  assert.match(source, /verify_zero_keys_timed \|\| restore_failed=1/);
  assert.match(source, /verify_runtime_roles_timed \|\| restore_failed=1/);
  assert.match(source, /"\$after_canon" != "\$BEFORE_CANON"/);
});

test('token mint waits only within a bounded policy-revalidated propagation window', () => {
  assert.match(source, /for attempt in \$\(seq 1 17\); do/);
  assert.match(source, /EXPOSURE_DEADLINE=\$\(\(SECONDS \+ 300\)\)/);
  assert.match(source, /run_before_deadline\(\)[\s\S]{0,240}timeout --signal=TERM "\$\{remaining\}s"/);
  assert.match(source, /CURRENT_POLICY="\$\(sa_policy_before_deadline\)"/);
  assert.match(source, /member_present "\$CURRENT_POLICY"/);
  assert.match(source, /canonical_policy "\$CURRENT_POLICY"[\s\S]{0,80}"\$AFTER_CANON"/);
  assert.match(source, /verify_zero_keys_before_deadline\s+verify_runtime_roles_before_deadline\s+if AUTH_TOKEN=/);
  assert.match(source, /remaining=\$\(\(EXPOSURE_DEADLINE - SECONDS\)\)[\s\S]{0,220}sleep "\$sleep_for"[\s\S]{0,180}SECONDS < EXPOSURE_DEADLINE/);
  assert.match(source, /Token impersonation propagation timeout/);
  assert.doesNotMatch(source, /add-iam-policy-binding[\s\S]*add-iam-policy-binding/);
});

test('all mutation and rollback network commands have command timeouts', () => {
  assert.match(source, /for tool in gcloud jq curl node sha256sum timeout/);
  assert.match(source, /run_before_deadline gcloud iam service-accounts add-iam-policy-binding/);
  assert.match(source, /run_timed gcloud iam service-accounts remove-iam-policy-binding/);
  assert.match(source, /run_before_deadline gcloud auth print-access-token/);
  assert.match(source, /verify_zero_keys_timed \|\| restore_failed=1/);
  assert.match(source, /verify_runtime_roles_timed \|\| restore_failed=1/);
  assert.match(source, /Token impersonation deadline expired/);
});

test('temporary IAM is fully restored before Auth lookup and harness execution', () => {
  const restoreAt = source.indexOf('if ! restore_iam_state');
  const lookupAt = source.indexOf('accounts:lookup');
  const harnessAt = source.indexOf('node tools/package7-staging-synthetic.mjs');
  assert.ok(restoreAt > 0 && lookupAt > restoreAt && harnessAt > lookupAt);
  assert.match(source, /restore_iam_state[\s\S]{0,240}GRANT_ATTEMPTED=0\s+MUTATION_STARTED=0/);
  assert.match(source, /printf '%s' "\$AUTH_TOKEN" \| node tools\/package7-staging-synthetic\.mjs/);
});

test('impersonation wrapper performs one exact absence lookup without printing or persisting token', () => {
  assert.match(source, /gcloud auth print-access-token --impersonate-service-account="\$SA"[\s\\]+--project="\$PROJECT"/);
  assert.match(source, /accounts:lookup/);
  assert.match(source, /unset AUTH_TOKEN/);
  assert.match(source, /printf '%s' "\$AUTH_TOKEN" \| node -e/);
  assert.doesNotMatch(source, /curl[^\n]*AUTH_TOKEN|echo .*AUTH_TOKEN/);
  assert.match(source, /rm -f -- "\$TMP_RESULT"/);
});

test('impersonation wrapper pins the complete executable helper provenance', () => {
  assert.match(source, /HARNESS_SHA='[0-9a-f]{64}'/);
  assert.match(source, /POLICY_SHA='[0-9a-f]{64}'/);
  assert.match(source, /WORKFLOW_SHA='dc7fd86bf53bd69f3d19f62716de2e0db89467489c1e20cc269ed1bfae81f4b2'/);
  assert.match(source, /ACCESS_SHA='60f24b245f9bb39a537eca253f6396345d1bba6ff271a9731c067bbc8f654e1f'/);
  assert.match(source, /INDEX_SHA='ceffbb1a3b304cc6c695bf2f2d8a753a36d1e9fbcfa7d71b9d1a8505d92b3a17'/);
  assert.match(source, /OBSERVABILITY_SHA='7d60d811fcab070d542413cb1c8e3b9e8607c8c6d49cf6e41a88532e2f248a2f'/);
  assert.match(source, /ADAPTER_SHA='7bed3229730049d70027680b70b4b760bec95edf8670d207e7d1016bb7cfea5d'/);
  assert.match(source, /sha256sum functions-account-admin\/account-admin-workflow\.js/);
  assert.match(source, /sha256sum functions-account-admin\/account-access-policy\.js/);
  assert.match(source, /sha256sum functions-account-admin\/index\.js/);
  assert.match(source, /sha256sum functions-account-admin\/account-admin-observability\.js/);
  assert.match(source, /sha256sum functions-account-admin\/account-admin-transaction-adapter\.js/);
});
