import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256')
  .update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');
const expected = Object.freeze({
  'firebase.package9.factor-emulator.json': '244dc51578695a9be43a7b22169964ac2d5230293a6408114b71182b72eb1604',
  'firestore.package9.factor-demo.rules': '7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-factor-transactions.emulator.test.mjs': '0c9f34b4820251c7b1c4984e26da7855a359f929deb4418f7df598f47a6b6f3e',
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

test('factor emulator boundary pins every reviewed source', () => {
  for (const [path, digest] of Object.entries(expected)) assert.equal(sha(path), digest, path);
});

test('factor matrix is literal demo Firestore-only with exact cleanup', () => {
  const config = JSON.parse(read('firebase.package9.factor-emulator.json'));
  assert.deepEqual(config.emulators.firestore, { host: '127.0.0.1', port: 8087 });
  assert.equal(config.emulators.ui.enabled, false);
  assert.equal(config.emulators.singleProjectMode, true);
  assert.equal(config.firestore.rules, 'firestore.package9.factor-demo.rules');
  assert.match(read('firestore.package9.factor-demo.rules'), /allow read, write: if false/);
  assert.equal(Object.hasOwn(config.emulators, 'auth'), false);
  assert.equal(Object.hasOwn(config.emulators, 'storage'), false);
  const matrix = read('tests/security-emulator/package9-factor-transactions.emulator.test.mjs');
  for (const value of ['demo-pal-package9-factor-transactions', '127.0.0.1:8087',
    'createPrivilegedFactorTransactionAdapter', 'createPrivilegedFactorOperationCoordinator',
    'createPrivilegedFactorRecoveryTransactionAdapter', 'createPrivilegedFactorRecoveryMechanism',
    'privilegedFactorRecoveryProofIssuance', 'privilegedFactorRecoveryResumeJobs',
    'Promise.all', 'synthetic ambiguous commit', 'synthetic transaction abort',
    'PAL_PACKAGE9_FACTOR_TRANSACTION_MATRIX_COMPLETE',
    'PAL_PACKAGE9_RECOVERY_TRANSACTION_MATRIX_COMPLETE', 'requireAbsent', 'deleteManifest']) {
    assert.ok(matrix.includes(value), value);
  }
  assert.equal((matrix.match(/^test\(/gm) || []).length, 3);
  assert.doesNotMatch(matrix, /firebase deploy|firebase login|gcloud|pal-safety-hub-staging|https:\/\//i);
  assert.doesNotMatch(matrix, /recursiveDelete|\.where\(|\.limit\(|\.orderBy\(/);
});
