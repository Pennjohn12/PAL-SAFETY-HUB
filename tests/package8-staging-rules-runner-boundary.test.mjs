import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');

test('rules-only runner pins exact demo artifacts and excludes cloud and Functions surfaces', () => {
  const runner = read('tools/package8-staging-rules-demo-run.ps1');
  assert.match(runner, /demo-pal-package8-staging-rules/);
  assert.match(runner, /--only','firestore,storage'/);
  assert.doesNotMatch(runner, /--only[^\r\n]*functions|firebase login|firebase deploy|gcloud|pal-safety-hub-staging/);
  for (const port of ['8089', '9199', '4409', '9150', '8285']) assert.match(runner, new RegExp(port));
  assert.match(runner, /PACKAGE8_STAGING_RULES_DEMO_PASS/);
  assert.match(runner, /# tests 5/);
  assert.match(runner, /Stop-ExactTree/);
  assert.match(runner, /Quote-WindowsArgument/);
  assert.match(runner, /Invoke-Bounded \$cli \$arguments \$tempRoot/);
  assert.match(runner, /Get-ValidatedJdkRoot/);
  assert.match(runner, /JDK_ARCHIVE_MANIFEST/);
  assert.doesNotMatch(runner, /Select-Object -First 1/);
  assert.match(runner, /Require-BoundedChildFile/);
  assert.match(runner, /Test-SafeRootShape/);
  assert.match(runner, /Remove-ExactArtifacts/);
  for (const stage of ['PROVENANCE', 'SOURCE_HASHES', 'CLI_VERSION', 'TEMP_PREFLIGHT', 'JDK_DOWNLOAD',
    'JDK_ARCHIVE_STAT', 'JDK_ARCHIVE_SIZE', 'JDK_ARCHIVE_HASH', 'JDK_ARCHIVE_MANIFEST', 'JDK_EXTRACT', 'JDK_JAVA_STAT',
    'JDK_JAVA_LAYOUT', 'JDK_JAVA_OWNER', 'EMULATOR_PROCESS', 'CLASSIFIER_PROCESS', 'RULES_EVIDENCE', 'CLEANUP']) {
    assert.match(runner, new RegExp(stage));
  }
  assert.match(runner, /Get-FixedReason/);
  assert.match(runner, /Get-FixedPhase/);
  assert.match(runner, /DIAG_RUNNER_STAGE/);
  assert.match(runner, /DIAG_RUNNER_REASON/);
  assert.match(runner, /DIAG_RULES_PHASE/);
  assert.match(runner, /PACKAGE8_STAGING_RULES_CLEANUP_(PASS|FAIL)/);
  for (const log of ['firebase-debug.log', 'firestore-debug.log', 'storage-debug.log']) assert.match(runner, new RegExp(log));
  assert.match(runner, /180000/);
  assert.match(runner, /201096952/);
  assert.match(runner, /192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f/);
});

test('rules-only classifier and deployable rules are exact hash pinned', () => {
  assert.equal(sha('tests/package8-rules-runner-fixture.mjs'),
    'c575dfd87f12d5485e3e06242e5d3bdf97356cf090b78d03d2f622a13527ceb2');
  assert.equal(sha('tools/package8-staging-rules-phase-classifier.js'),
    '365a6e77c2175985a097f49954102a261fd63ccdbcedd189ad8f9c0d9a6f166f');
  assert.equal(sha('firebase.package8.staging-rules-emulator.json'),
    '031e438a60569f4014d0c4191745075a2b2e07e8db7c82c7c0bb1a75240229da');
  assert.equal(sha('tests/security-emulator/package8-browser-denials.emulator.test.mjs'),
    '7d60420aa4da3fd61ab0132db0d227eef00a5413015345dfd5d841d293fa9c41');
  assert.equal(sha('firestore.staging.rules'),
    '6c3e61d5f93dabafc469bde319906be4ef3c75b415671d755f5d11261e6f225e');
  assert.equal(sha('storage.staging.rules'),
    'f0f5c0a597d1903b0e68ba7233f5d81cf135672f9e489346514f37fc3e6679c4');
});

test('rules-only marker contract remains exact and bounded', () => {
  const classifier = read('tools/package8-staging-rules-phase-classifier.js');
  for (const marker of ['RULES_GUARD', 'RULES_INITIALIZED', 'ACTOR_ANONYMOUS', 'ACTOR_EMPLOYEE',
    'ACTOR_OFFICE', 'ACTOR_ADMIN', 'MANIFEST', 'CLEANUP']) assert.match(classifier, new RegExp(marker));
  assert.doesNotMatch(classifier, /console\.log\(|exception\.message|response\.body/);
});
