import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256')
  .update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');
const expected = Object.freeze({
  'firebase.package9.factor-emulator.json': '244dc51578695a9be43a7b22169964ac2d5230293a6408114b71182b72eb1604',
  'firestore.package9.factor-demo.rules': '7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-factor-transactions.emulator.test.mjs': '0c9f34b4820251c7b1c4984e26da7855a359f929deb4418f7df598f47a6b6f3e',
  'tests/package9-factor-emulator-boundary.test.mjs': '61a2928aac44fb0bd3fc4496aec990322de8fe92bf8828a25b18874bdaa361ea',
  'functions/privileged-factor-operation-coordinator.js': '13186b067ebac0a1f115f1b497b0e762fbf47b82a2d0e4fd454bb1c0285bee33',
  'functions/privileged-factor-transaction-adapter.js': '0d4e0c4c0376e853ab05ff04f276033c486f3dd06405bbbf185932ffb35f9d15',
  'functions/privileged-factor-recovery-policy.js': 'f6088b8e89289ce044b58d0de34bf9f5d89c779aafbccdd3f3f1225dbe024e2e',
  'functions/privileged-factor-receipt.js': '7fe4842f5be76e090be39e65c1bbcf178b2908e28b5ea716ba033038d9d54036',
  'functions/privileged-factor-recovery-mechanism.js': '0150b91a203999a4439e9279e1ade0e0a6dbaedab54563173da3b7b7d7c94f5a',
  'functions/privileged-factor-recovery-transaction-adapter.js': '9d218b03685e1b3eb09e77d4cb67dcdd2e22d83cdd91b4872c59c12668fd52b9',
  'functions/privileged-factor-recovery-security-event.js': '8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe',
  'functions/privileged-factor-recovery-resume-contract.js': 'b2e85578a6953dca21ae9769324b469d094fb911f738be77bfe4f679cc00ea95',
  'functions/privileged-factor-recovery-proof-issuer.js': '0bb967157391dfd2f76abe54a6811242b92c0bd510026a31207b74c96ffef080',
  'functions-employee-link/privileged-auth-policy.js': '6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046',
  'tools/package9-factor-transaction-phase-classifier.js': '6408151dde2e84efae40df10b2f74fb453c1f2a70d8b883f0b400e3ea6ff1d6d',
  'tests/package9-factor-transaction-classifier.test.cjs': '1ae5d9107c19fd02f3fb2f0ab271a32dc31a974fa4ffa6b92065bb3e74a6a1ab',
  'tools/package9-factor-emulator-deps/package.json': 'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
  'tools/package9-factor-emulator-deps/pnpm-lock.yaml': '483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
  'tools/package9-factor-firestore-preflight.cjs': '840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
});

test('factor launcher boundary pins every execution input', () => {
  for (const [path, digest] of Object.entries(expected)) assert.equal(sha(path), digest, path);
});

test('runner is one literal demo Firestore-only bounded command', () => {
  const runner = read('tools/package9-factor-transaction-emulator-run.ps1');
  for (const value of ['demo-pal-package9-factor-transactions', '127.0.0.1:8087',
    "'--only','firestore'", 'Initialize-SecureWorkspace', 'Read-ValidatedJdkRoot',
    'Stop-ExactTree', 'Wait-CopyTasks', 'Invoke-Bounded', 'CreateNoWindow = $true',
    'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_PASS', 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_PASS']) {
    assert.ok(runner.includes(value), value);
  }
  for (const value of ['pnpm.mjs', '--frozen-lockfile', '--ignore-scripts',
    '11.25.0', 'PAL_PACKAGE9_FACTOR_DEPS_ROOT', 'PACKAGE9_FACTOR_FIRESTORE_DEPENDENCY_PASS',
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security']) {
    assert.ok(runner.includes(value), value);
  }
  for (const port of ['8087', '4400', '9150', '8285']) assert.ok(runner.includes(port), port);
  assert.doesNotMatch(runner,
    /firebase login|firebase deploy|\bgcloud(?:\.cmd|\.exe|\s)|pal-safety-hub-staging|--only','[^']*(?:auth|storage|functions)/i);
  assert.doesNotMatch(runner, /Stop-Process\s+-Name|taskkill|Get-Process\s+\*/i);
});

test('runner pins reviewed CLI JDK Node sources and exact evidence', () => {
  const runner = read('tools/package9-factor-transaction-emulator-run.ps1');
  for (const value of ['14.11.0', '92825416',
    '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237',
    '229046258', 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8',
    '201096952', '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f',
    'PHASE=PASS;COMPLETE=1;VALID=1', 'ROW_FACTOR_CAS_FAILED', 'ROW_FACTOR_DRIFT_FAILED',
    'ROW_RECOVERY_FAILED', 'MULTIPLE_ROWS_FAILED', 'ROW_UNDETERMINED',
    '# tests 3', '# pass 3', '# fail 0', '180000', '2097152']) {
    assert.ok(runner.includes(value), value);
  }
});

test('runner emits bounded diagnostics and exact cleanup only', () => {
  const runner = read('tools/package9-factor-transaction-emulator-run.ps1');
  assert.match(runner, /Require-Absent \$tempRoot/);
  assert.ok(runner.indexOf('Require-Absent $tempRoot') < runner.indexOf('Require-OwnedFile $node'));
  for (const [stage, path] of [
    ['TOOL_NODE', '$node'], ['TOOL_PNPM_ENTRY', '$pnpmEntry'],
    ['TOOL_PNPM_BUNDLE', '$pnpmBundle'], ['TOOL_FIREBASE_CLI', '$cli']
  ]) assert.match(runner, new RegExp(`\\$lastStage = '${stage}'\\s+Require-OwnedFile \\$${path.slice(1)}\\b`));
  assert.match(runner, /Require-OwnedFile \$pnpmBundle 13891041 'ddc64218bc85fb88d28b5def06eb01fafb39cb67f7a9465ce736456658cc7f11'/);
  assert.match(runner, /if \(\$workspaceCreated\) \{ Remove-ExactArtifacts \}/);
  assert.match(runner, /if \(\$selfCreated -and \(Test-Path -LiteralPath \$selfRoot\)\)/);
  assert.match(runner, /Remove-ExactArtifacts/);
  assert.match(runner, /Require-PortsClear/);
  assert.doesNotMatch(runner, /Write-Output\s+(?:\$combined|\$_\.Exception\.Message)|Tee-Object/i);
});

test('runner preserves pre-existing main and self-test roots byte-for-byte', () => {
  const runner = new URL('../tools/package9-factor-transaction-emulator-run.ps1', import.meta.url);
  const cases = [
    {
      root: 'C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-factor-transaction-a28b44b', args: [],
      stdout: 'DIAG_RUNNER_STAGE=TEMP_ABSENCE\nDIAG_RUNNER_REASON=PROVENANCE\nDIAG_FACTOR_PHASE=PHASE_UNDETERMINED\nPACKAGE9_FACTOR_TRANSACTION_EMULATOR_FAIL\nPACKAGE9_FACTOR_TRANSACTION_CLEANUP_PASS'
    },
    {
      root: 'C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-factor-runner-selftest-a28b44b', args: ['-SelfTest'],
      stdout: 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_FAIL'
    }
  ];
  for (const item of cases) {
    assert.equal(fs.existsSync(item.root), false, `precondition ${item.root}`);
    fs.mkdirSync(item.root);
    const sentinel = `${item.root}\\sentinel.bin`;
    const bytes = Buffer.from([0, 1, 2, 127, 128, 254, 255]);
    fs.writeFileSync(sentinel, bytes, { flag: 'wx' });
    try {
      const result = spawnSync('powershell.exe',
        ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
          '-File', runner.pathname.slice(1), ...item.args],
        { encoding: 'utf8', timeout: 15_000, windowsHide: true });
      assert.equal(result.status, 1);
      assert.equal(result.stdout.trim().replaceAll('\r', ''), item.stdout);
      assert.equal(result.stderr, '');
      assert.deepEqual(fs.readFileSync(sentinel), bytes);
    } finally {
      fs.unlinkSync(sentinel);
      fs.rmdirSync(item.root);
    }
  }
});

test('runner cleans only a root created by its simulated ACL-failure invocation', () => {
  const runner = new URL('../tools/package9-factor-transaction-emulator-run.ps1', import.meta.url);
  const result = spawnSync('powershell.exe',
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', runner.pathname.slice(1), '-AclFailureSelfTest'],
    { encoding: 'utf8', timeout: 15_000, windowsHide: true });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'PACKAGE9_FACTOR_TRANSACTION_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(result.stderr, '');
});

test('runner process timeout stream drain PID tree and temp cleanup self-test passes', () => {
  const runner = new URL('../tools/package9-factor-transaction-emulator-run.ps1', import.meta.url);
  const result = spawnSync('powershell.exe',
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', runner.pathname.slice(1), '-SelfTest'],
    { encoding: 'utf8', timeout: 15_000, windowsHide: true });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_PASS');
  assert.equal(result.stderr, '');
});
