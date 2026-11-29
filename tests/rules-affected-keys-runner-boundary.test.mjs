import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');
const require = createRequire(import.meta.url);

test('affected-keys runner profile is exact, local, Firestore-only, and bounded', () => {
  const runner = read('tools/package9-factor-transaction-emulator-run.ps1');
  for (const literal of [
    'RulesAffectedKeys', 'demo-pal-rules-affected-keys',
    'firebase.rules-affected-keys-emulator.json',
    'tests\\security-emulator\\rules-affected-keys.emulator.test.mjs',
    'tools\\rules-affected-keys-phase-classifier.js',
    'tools\\rules-affected-keys-client-preflight.cjs',
    'tools\\rules-affected-keys-run-lock.ps1',
    'tests/rules-affected-keys-tap-marker.fixture.mjs',
    'tests\\security-emulator\\package.json',
    'tests\\security-emulator\\pnpm-lock.yaml',
    'pal-rules-affected-keys-r01', '127.0.0.1:8093',
    '8093', '4413', '9150', '8285',
    'PAL_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP_COMPLETE',
    'DIAG_RULES_AFFECTED_KEYS_POSITIVE',
    'DIAG_RULES_AFFECTED_KEYS_RUN_DIAGNOSTIC',
    'PACKAGE8_RULES_AFFECTED_KEYS_EMULATOR_PASS',
    'PACKAGE8_RULES_AFFECTED_KEYS_CLEANUP_PASS'
  ]) assert.ok(runner.includes(literal), `missing ${literal}`);
  assert.match(runner, /--only','firestore'/);
  assert.match(runner, /RULES_AFFECTED_KEYS_CLIENT_DEPENDENCY_PASS/);
  assert.match(runner, /\$Executor -cne 'CONTROL_ROOM'/);
  assert.doesNotMatch(runner.slice(0, runner.indexOf("$runCode = 1")), /\. \$runLockHelper/);
  const main = runner.slice(runner.indexOf("$lastStage = 'RUN_LOCK'"));
  assert.ok(main.indexOf('Require-OwnedFile $runLockHelper') < main.indexOf('. $runLockHelper'));
  assert.ok(main.indexOf('. $runLockHelper') < main.indexOf('New-RulesAffectedKeysRunLock'));
  assert.ok(main.indexOf('New-RulesAffectedKeysRunLock') < main.indexOf('Require-Absent $tempRoot'));
  assert.match(runner, /Remove-OwnedRulesAffectedKeysRunLock/);
  assert.match(runner, /Copy-Item[^\n]+rules-affected-keys\.emulator\.test\.mjs/);
  assert.match(runner, /Copy-Item[^\n]+rules-affected-keys-fixture-ownership\.mjs/);
  assert.match(runner, /# tests 8/);
  assert.match(runner, /# pass 8/);
  assert.match(runner, /# fail 0/);
  assert.match(runner, /POSITIVE=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24/);
  assert.match(runner, /RUN_DIAGNOSTIC=\(NONE\|EXPRESSION_BUDGET\|DOCUMENT_ACCESS_ERROR\|MISSING_FIELD\|ORDINARY_DENIAL\|UNCLASSIFIED\)/);
  assert.match(runner, /CLEANUP=1;RUN_DIAGNOSTIC=NONE/);
  assert.match(runner, /\$workspaceCreationAuthorized = \$true/);
  assert.match(runner, /if \(\$workspaceCreationAuthorized -and \(Test-Path -LiteralPath \$tempRoot\)\) \{ Remove-ExactArtifacts \}/);
  assert.match(runner, /if \(\$workspaceCreationAuthorized -and \(Test-Path -LiteralPath \$tempRoot\)\) \{ Remove-ExactArtifacts \}/);
  assert.match(runner, /Require-Absent \$tempRoot\s+Require-PortsClear/);
  assert.match(runner, /Remove-OwnedRulesAffectedKeysRunLock/);
  assert.match(runner, /if \(\$cleanupFailed\) \{ \$fixedReason = 'CLEANUP'; \$runCode = 1 \} else \{ \$cleanupPassed = \$true \}/);
  assert.doesNotMatch(runner, /firebase login|firebase deploy|gcloud functions|pal-safety-hub-staging/);
});

test('exclusive run lock uses create-new/no-share and mocked lifecycle refuses races and foreign release', () => {
  assert.equal(sha('tools/rules-affected-keys-run-lock.ps1'), '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78');
  assert.equal(sha('tests/rules-affected-keys-run-lock.mock.test.ps1'), 'd0e3d0782535b81240f0876553b15ad9a7bfe6891df6db5923cb36c7022ece8c');
  assert.equal(sha('tests/rules-affected-keys-tap-marker.fixture.mjs'), 'cc951f9dee5975bb31f7dcee281aa05e35c16f175486fbf214b6e5b7b0d18a8e');
  const helper = read('tools/rules-affected-keys-run-lock.ps1');
  assert.match(helper, /FileMode\]::CreateNew/);
  assert.match(helper, /FileShare\]::None/);
  assert.match(helper, /RUN_LOCK_HELD/);
  assert.match(helper, /RUN_LOCK_NOT_OWNED/);
  assert.match(helper, /RUN_LOCK_RELEASE_FAILED/);
  const pwsh = 'C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe';
  const result = spawnSync(pwsh, ['-NoProfile', '-File', new URL('./rules-affected-keys-run-lock.mock.test.ps1', import.meta.url).pathname.slice(1)],
    { encoding: 'utf8', windowsHide: true });
  assert.equal(result.status, 0, result.stdout);
  assert.equal(result.stderr, '');
  assert.equal(result.stdout.trim(), 'RULES_AFFECTED_KEYS_RUN_LOCK_MOCK_PASS');
});

test('affected-keys dependency preflight pins client SDKs inside the temporary root', () => {
  const preflight = read('tools/rules-affected-keys-client-preflight.cjs');
  assert.match(preflight, /rules-unit-testing/);
  assert.match(preflight, /4\.0\.1/);
  assert.match(preflight, /firebase\/firestore/);
  assert.match(preflight, /11\.10\.0/);
  assert.match(preflight, /RULES_AFFECTED_KEYS_CLIENT_DEPENDENCY_PASS/);
  assert.match(preflight, /path\.relative/);
});

test('affected-keys classifier requires exact titles, summary, cleanup and zero exit', () => {
  const classifier = read('tools/rules-affected-keys-phase-classifier.js');
  for (const title of [
    'main: allowed profile, project, and field-form edits remain available',
    'main: adding unauthorized fields is denied',
    'main: removing unauthorized fields is denied',
    'main: sparse eligible actor cannot add privilege or re-add protected fields',
    'employee-link: allowed profile, project, and field-form edits remain available',
    'employee-link: adding unauthorized fields is denied',
    'employee-link: removing unauthorized fields is denied',
    'employee-link: sparse eligible actor cannot add privilege or re-add protected fields'
  ]) assert.ok(classifier.includes(title));
  assert.match(classifier, /PAL_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP_COMPLETE/);
  assert.doesNotMatch(classifier, /console\.log|exception\.message|response\.body/);
  const { TITLES, CLEANUP, STAGES, POSITIVE_STEPS, classifyRunDiagnostic, classify } = require('../tools/rules-affected-keys-phase-classifier.js');
  const rows = TITLES.flatMap((title, index) => [`# Subtest: ${title}`, `ok ${index + 1} - ${title}`]);
  const stageRows = STAGES.map(stage => `# PAL_RULES_AFFECTED_KEYS_STAGE=${stage}`);
  const positiveRows = POSITIVE_STEPS.map(index => `# PAL_RULES_AFFECTED_KEYS_POSITIVE=${index}`);
  const exact = [...stageRows, ...positiveRows, ...rows, CLEANUP, '1..8', '# tests 8', '# suites 0', '# pass 8', '# fail 0',
    '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  assert.deepEqual(classify(exact, 0), { phase: 'PASS', complete: true, valid: true,
    failed: 'NONE', positive: POSITIVE_STEPS.join(','), setup: 'BEFORE_HOOK_COMPLETE', cleanup: true, diagnostic: 'NONE' });
  assert.equal(classify(exact, 1).phase, 'CHILD_NONZERO');
  assert.equal(classify(exact.replace(CLEANUP, ''), 0).phase, 'MATRIX_FAILED');
  assert.equal(classify(exact.replace(TITLES[0], `${TITLES[0]} lookalike`), 0).phase, 'MATRIX_FAILED');
  assert.equal(classify(exact.replace(`ok 1 - ${TITLES[0]}`, ''), 0).phase, 'MATRIX_FAILED');
  assert.equal(classify(exact.replace(`ok 2 - ${TITLES[1]}`, `not ok 2 - ${TITLES[1]}`), 0).failed, '2');
  assert.equal(classify(`${exact}\nnot ok`, 0).valid, false);
  assert.equal(classify(`${exact}\n# pass 8`, 0).valid, false);
  assert.equal(classify(`${exact}\n# fail 1`, 0).valid, false);
  assert.equal(classify(`${exact}\n# tests 9`, 0).valid, false);
  assert.equal(classify(`${exact}\n1..9`, 0).valid, false);
  const beforeHookFailure = [stageRows[0], stageRows[1], ...TITLES.map((title, index) => `not ok ${index + 1} - ${title}`)].join('\n');
  assert.deepEqual(classify(beforeHookFailure, 1), { phase: 'MATRIX_FAILED', complete: false, valid: true,
    failed: '1,2,3,4,5,6,7,8', positive: 'NONE', setup: 'BEFORE_HOOK_ENTERED', cleanup: false, diagnostic: 'UNCLASSIFIED' });
  const beforeHookWithCleanup = [stageRows[0], stageRows[1], ...TITLES.map((title, index) =>
    `not ok ${index + 1} - ${title}`), '# PAL_RULES_AFFECTED_KEYS_POSITIVE=1',
    '# PAL_RULES_AFFECTED_KEYS_POSITIVE=13', stageRows.at(-2), stageRows.at(-1), CLEANUP].join('\n');
  assert.deepEqual(classify(beforeHookWithCleanup, 1), { phase: 'MATRIX_FAILED', complete: false, valid: true,
    failed: '1,2,3,4,5,6,7,8', positive: '1,13', setup: 'BEFORE_HOOK_ENTERED', cleanup: true, diagnostic: 'UNCLASSIFIED' });
  assert.equal(classify(`${beforeHookFailure}\n# PAL_RULES_AFFECTED_KEYS_POSITIVE=2\n# PAL_RULES_AFFECTED_KEYS_POSITIVE=1`, 1).valid, false);
  assert.equal(classify(`${beforeHookFailure}\n# PAL_RULES_AFFECTED_KEYS_POSITIVE=1\n# PAL_RULES_AFFECTED_KEYS_POSITIVE=1`, 1).valid, false);
  assert.equal(classify(`${beforeHookFailure}\n# PAL_RULES_AFFECTED_KEYS_POSITIVE=25`, 1).valid, false);
  const markerFixture = new URL('./rules-affected-keys-tap-marker.fixture.mjs', import.meta.url).pathname.slice(1);
  const { NODE_TEST_CONTEXT: _nodeTestContext, ...childEnv } = process.env;
  const framed = spawnSync(process.execPath, ['--test', '--test-reporter=tap', markerFixture],
    { encoding: 'utf8', windowsHide: true, env: childEnv });
  assert.equal(framed.status, 0, framed.stdout);
  assert.equal(framed.stderr, '');
  assert.match(framed.stdout, /# PAL_RULES_AFFECTED_KEYS_STAGE=MODULE_GUARD_PASS/);
  assert.match(framed.stdout, /# PAL_RULES_AFFECTED_KEYS_POSITIVE=1/);
  assert.deepEqual(classify(framed.stdout, 1), { phase: 'MATRIX_FAILED', complete: false, valid: true,
    failed: 'NONE', positive: '1', setup: 'MODULE_GUARD_PASS', cleanup: false, diagnostic: 'UNCLASSIFIED' });
  assert.equal(classify(`${stageRows[0]}\n${stageRows.at(-1)}`, 1).valid, false);
  assert.equal(classify(`${beforeHookFailure}\nnot ok 9 - secret`, 1).valid, false);

  // Message forms are based on Firebase's documented 1,000-expression limit and actual firebase-tools emulator diagnostics.
  const expression = "Unable to evaluate the expression as the maximum of 1000 expressions to evaluate has been reached. for 'update' @ L179";
  const access = "Service call error. Function: [get], Argument: [path_value { segments { simple: projects } segments { simple: fixture } }]. for 'update' @ L22";
  const missing = "Property status is undefined on object. for 'update' @ L5";
  const denial = "false for 'update' @ L179";
  assert.equal(classifyRunDiagnostic(expression), 'EXPRESSION_BUDGET');
  for (const operation of ['get', 'exists', 'getAfter', 'existsAfter']) {
    assert.equal(classifyRunDiagnostic(access.replace('[get]', `[${operation}]`)), 'DOCUMENT_ACCESS_ERROR');
  }
  assert.equal(classifyRunDiagnostic(missing), 'MISSING_FIELD');
  assert.equal(classifyRunDiagnostic(denial), 'ORDINARY_DENIAL');
  assert.equal(classifyRunDiagnostic(`${expression}\n${denial}`), 'EXPRESSION_BUDGET');
  assert.equal(classifyRunDiagnostic(`${access}\n${missing}`), 'UNCLASSIFIED');
  for (const malformed of ['', null, { message: missing }, 'Property secret@example.invalid is undefined on object.',
    "Service call error. Function: [delete], Argument: [path_value { token: sensitive }]. for 'update' @ L22",
    `false for 'create' @ L179`, `false for 'update' @ Lsecret`, `sensitive=${'x'.repeat(4194305)}`]) {
    assert.equal(classifyRunDiagnostic(malformed), 'UNCLASSIFIED');
  }
  const failedPositiveWithExpectedNegative = `${beforeHookFailure}\n${denial}`;
  assert.equal(classify(failedPositiveWithExpectedNegative, 1).diagnostic, 'ORDINARY_DENIAL');
  assert.equal(classify(failedPositiveWithExpectedNegative, 1).failed, '1,2,3,4,5,6,7,8');

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'affected-keys-cause-'));
  try {
    const stdout = path.join(root, 'stdout.log');
    const stderr = path.join(root, 'stderr.log');
    fs.writeFileSync(stdout, `${beforeHookFailure}\n${access}\nsecret@example.invalid\n`, { flag: 'wx' });
    fs.writeFileSync(stderr, '', { flag: 'wx' });
    const cli = spawnSync(process.execPath, [new URL('../tools/rules-affected-keys-phase-classifier.js', import.meta.url).pathname.slice(1), '1', stdout, stderr],
      { encoding: 'utf8', windowsHide: true });
    assert.equal(cli.status, 0);
    assert.equal(cli.stderr, '');
    assert.match(cli.stdout, /;RUN_DIAGNOSTIC=DOCUMENT_ACCESS_ERROR\n$/);
    assert.doesNotMatch(cli.stdout, /secret|projects|fixture|path_value|Service call/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
