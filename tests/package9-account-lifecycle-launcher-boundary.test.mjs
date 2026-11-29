import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');

const expected = Object.freeze({
  'firebase.package7.emulator.json': '65600470c547203e938506d95cdbe0064723f91e0251815808843a2066d001ed',
  'tests/security-emulator/package7-account-transactions.emulator.test.mjs': 'd41f28cf299242d4e6d606bf992a57e97d4b7c964fb90158d81833944adab605',
  'tests/package9-account-admin-emulator-boundary.test.mjs': '781b65542280da1f1c9f6f9a774dab622e41f9398835264493ce49707b348e10',
  'functions-account-admin/account-admin-transaction-adapter.js': '8cbe0eda82cbbeb3ba7d12f25f208e0c20b81aadca196632c706398269ea1c6d',
  'functions-account-admin/account-admin-workflow.js': 'ce2d7dadc24a93987c857192bcb0aa3aff518f240f2ac960e66d622095d78901',
  'functions-account-admin/account-access-policy.js': '60f24b245f9bb39a537eca253f6396345d1bba6ff271a9731c067bbc8f654e1f',
  'functions-account-admin/privileged-role-lifecycle-policy.js': '007b581d549a8aee56364d4b66475b492636d2e006dec7767527427016af9631',
  'functions/privileged-role-lifecycle-policy.js': '007b581d549a8aee56364d4b66475b492636d2e006dec7767527427016af9631',
  'tools/package9-account-lifecycle-phase-classifier.js': '4186a636e574500161e0cf67644adb476530e9343a8932fcb9482d8158eaa549',
  'tests/package9-account-lifecycle-classifier.test.cjs': '36a33d856da763e39213a848fabb9bdd0ca657060825c04b287b362676e4ec84'
});

test('Package 9 execution boundary pins every reviewed source and evidence artifact', () => {
  for (const [path, digest] of Object.entries(expected)) assert.equal(sha(path), digest, path);
});

test('Package 9 launcher is literal demo Firestore-only and bounded', () => {
  const runner = read('tools/package9-account-lifecycle-emulator-run.ps1');
  assert.match(runner, /demo-pal-package7-account-transactions/);
  assert.match(runner, /FIRESTORE_EMULATOR_HOST','127\.0\.0\.1:8085/);
  assert.match(runner, /'--only','firestore'/);
  assert.doesNotMatch(runner, /'--only','[^']*(?:storage|functions|auth)|firebase login|firebase deploy|\bgcloud(?:\.cmd|\.exe|\s)|pal-safety-hub-staging/i);
  for (const port of ['8085', '4400', '9150', '8285']) assert.match(runner, new RegExp(port));
  assert.match(runner, /Initialize-SecureWorkspace/);
  assert.match(runner, /SetAccessRuleProtection\(\$true,\$false\)/);
  assert.match(runner, /Read-ValidatedJdkRoot/);
  assert.match(runner, /Stop-ExactTree/);
  assert.match(runner, /Wait-CopyTasks/);
  assert.match(runner, /Invoke-Bounded \$cli \$arguments \$tempRoot/);
  assert.match(runner, /CreateNoWindow = \$true/);
  assert.match(runner, /2097152/);
  assert.match(runner, /180000/);
  assert.doesNotMatch(runner, /Stop-Process\s+-Name|taskkill|Get-Process\s+\*/i);
});

test('Package 9 launcher pins reviewed tools JDK and exact success evidence', () => {
  const runner = read('tools/package9-account-lifecycle-emulator-run.ps1');
  assert.match(runner, /92825416/);
  assert.match(runner, /3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237/);
  assert.match(runner, /229046258/);
  assert.match(runner, /c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8/);
  assert.match(runner, /14\.11\.0/);
  assert.match(runner, /microsoft-jdk-21\.0\.12\.1-windows-x64\.zip/);
  assert.match(runner, /201096952/);
  assert.match(runner, /192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f/);
  assert.match(runner, /PHASE=PASS;COMPLETE=1;VALID=1/);
  assert.match(runner, /# tests 2/);
  assert.match(runner, /# pass 2/);
  assert.match(runner, /# fail 0/);
  assert.match(runner, /PACKAGE9_ACCOUNT_LIFECYCLE_EMULATOR_PASS/);
  assert.match(runner, /PACKAGE9_ACCOUNT_LIFECYCLE_CLEANUP_PASS/);
  assert.doesNotMatch(runner, /Write-Output\s+(?:\$combined|\$_\.Exception\.Message)|Tee-Object/i);
});

test('demo config and matrix marker remain exact and non-cloud', () => {
  const config = JSON.parse(read('firebase.package7.emulator.json'));
  assert.equal(config.emulators.firestore.host, '127.0.0.1');
  assert.equal(config.emulators.firestore.port, 8085);
  assert.equal(config.emulators.ui.enabled, false);
  const matrix = read('tests/security-emulator/package7-account-transactions.emulator.test.mjs');
  assert.equal((matrix.match(/PAL_PACKAGE9_ACCOUNT_LIFECYCLE_MATRIX_COMPLETE/g) || []).length, 1);
  assert.match(matrix, /reviewedEmulatorHost = '127\.0\.0\.1:8085'/);
  assert.match(matrix, /configuredEmulatorHost !== reviewedEmulatorHost/);
  assert.match(matrix, /demo-pal-package7-account-transactions/);
  assert.doesNotMatch(matrix, /pal-safety-hub-staging|firebase deploy|firebase login|https:\/\//i);
});
