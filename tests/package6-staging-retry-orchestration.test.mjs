import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('../tools/run-package6-staging-retry-rehearsal.sh', import.meta.url), 'utf8');
const env = fs.readFileSync(new URL('../functions-public-intake/.env.pal-safety-hub-staging', import.meta.url), 'utf8');

test('authoritative Staging retry source stays disabled and empty', () => {
  assert.match(env, /^PAL_INITIAL_SCAN_RETRY_MODE=disabled$/m);
  assert.match(env, /^PAL_INITIAL_SCAN_RETRY_AUTHORIZATION_ID=$/m);
  assert.match(source, /git worktree add --detach/);
  assert.match(source, /PAL_INITIAL_SCAN_RETRY_MODE=synthetic-exact/);
});

test('orchestrator requires exact clean pre-state and exact accepted digest', () => {
  assert.match(source, /job pre-state differs/);
  assert.match(source, /scanner traffic pre-state differs/);
  assert.match(source, /callback Invoker pre-state not proven absent/);
  assert.match(source, /unscanned viewer pre-state not proven absent/);
  assert.match(source, /REVIEWED_SCRIPT_SHA256/);
  assert.match(source, /pnpm --dir "\$SYNTHETIC_WORKTREE\/functions-public-intake" install --frozen-lockfile --prod/);
  assert.match(source, /pnpm --dir "\$DISABLED_WORKTREE\/functions-public-intake" install --frozen-lockfile --prod/);
  assert.match(source, /\.status\.traffic \| length/);
  assert.match(source, /\.status\.traffic\[0\]\.percent == 100/);
  assert.match(source, /retry_env_state\(\)/);
  assert.match(source, /--format=json/);
  assert.match(source, /modePresent:/);
  assert.match(source, /retry environment pre-state inventory failed/);
  assert.match(source, /scanner_callback_env_state\(\)/);
  assert.match(source, /\.spec\.template\.spec\.containers\[0\]\.env \/\/ \[\]/);
  assert.match(source, /scanner callback environment pre-state not proven absent/);
  assert.match(source, /result="\$\(jq -r/);
  assert.match(source, /case "\$result" in true\).*present.*false\).*absent.*\*\) return 2/);
  assert.match(source, /sha256:e0de7bbb029eb9d342bd56b9e215fab33d39f27eb3fe23f42728ed920cedd7cb/);
  assert.match(source, /scanner callback revision digest mismatch/);
});

test('orchestrator always restores mode job traffic IAM and cleanup', () => {
  assert.match(source, /trap on_exit EXIT/);
  assert.match(source, /scheduler jobs pause/);
  assert.match(source, /--to-revisions "\$ROLLBACK_REVISION=100"/);
  assert.match(source, /remove-iam-policy-binding "\$CALLBACK_SERVICE"/);
  assert.match(source, /remove-iam-policy-binding "\$UNSCANNED_BUCKET"/);
  assert.match(source, /deploy_disabled/);
  assert.match(source, /synthetic-retry\.mjs" cleanup/);
  assert.match(source, /synthetic-retry\.mjs" absence/);
  assert.match(source, /RESTORE_FAIL job-verify/);
  assert.match(source, /RESTORE_FAIL traffic-verify/);
  assert.match(source, /RESTORE_FAIL mode-verify/);
  assert.match(source, /RESTORE_FAIL id-verify/);
  assert.match(source, /"\$SYNTHETIC_DEPLOYED" == 0 && "\$live_mode_present" == false/);
  assert.match(source, /RESTORE_FAIL env-inventory/);
  assert.match(source, /RESTORE_FAIL callback-env-inventory/);
  assert.match(source, /ROLLBACK_FAILED/);
});

test('each forced run pauses immediately and waits for a new successful result', () => {
  assert.match(source, /scheduler jobs resume/);
  assert.match(source, /scheduler jobs run/);
  assert.match(source, /lastAttemptTime/);
  assert.match(source, /status\.code/);
  assert.match(source, /forced retry result timeout/);
  assert.equal((source.match(/run_once\n/g) || []).length, 2);
});
