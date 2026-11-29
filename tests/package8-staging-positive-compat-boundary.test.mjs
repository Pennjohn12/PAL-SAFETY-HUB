import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(path, 'utf8');
const hash = path => crypto.createHash('sha256').update(fs.readFileSync(path)).digest('hex');

test('positive compatibility boundary is exact demo Firestore and Storage only', () => {
  const config = JSON.parse(read('firebase.package8.staging-compat-emulator.json'));
  assert.equal(config.firestore.rules, 'firestore.staging.rules');
  assert.equal(config.storage.rules, 'storage.staging.rules');
  assert.deepEqual(Object.keys(config.emulators).sort(), ['firestore', 'hub', 'singleProjectMode', 'storage', 'ui'].sort());
  assert.equal(config.emulators.firestore.port, 8090);
  assert.equal(config.emulators.storage.port, 9200);
  assert.equal(config.emulators.hub.port, 4410);
  assert.equal(config.emulators.ui.enabled, false);
});

test('matrix uses exact deployable rules and excludes email authority credit', () => {
  assert.equal(hash('firestore.staging.rules'), '6c3e61d5f93dabafc469bde319906be4ef3c75b415671d755f5d11261e6f225e');
  assert.equal(hash('storage.staging.rules'), 'f0f5c0a597d1903b0e68ba7233f5d81cf135672f9e489346514f37fc3e6679c4');
  const source = read('tests/security-emulator/package8-staging-positive-compat.emulator.test.mjs');
  for (const marker of ['REGISTRATION','SELF_READS','PROJECT_UID','DENIED_STATES','RESERVED_DENIALS','MANIFEST','CLEANUP'])
    assert.match(source, new RegExp(`P8_COMPAT ${marker}`));
  assert.doesNotMatch(source, /memberEmails|foremanEmails|newest|emailMatch/);
  assert.doesNotMatch(source, /firebase deploy|firebase login|pal-safety-hub-staging/);
});

test('compatibility runner and classifier are fixed local-only boundaries', () => {
  const runner = read('tools/package8-staging-compat-demo-run.ps1');
  const classifier = read('tools/package8-staging-compat-phase-classifier.js');
  for (const value of ['demo-pal-package8-staging-compat','8090','9200','4410','9150','8285',
    'PACKAGE8_STAGING_COMPAT_DEMO_PASS','PACKAGE8_STAGING_COMPAT_CLEANUP_PASS','# tests 6','# pass 6','# fail 0'])
    assert.match(runner, new RegExp(value));
  assert.match(runner, /--only','firestore,storage'/);
  assert.doesNotMatch(runner, /firebase login|firebase deploy|--only[^\r\n]*functions|pal-safety-hub-staging/);
  for (const marker of ['GUARD','INITIALIZED','REGISTRATION','SELF_READS','PROJECT_UID','DENIED_STATES','RESERVED_DENIALS','MANIFEST','CLEANUP'])
    assert.match(classifier, new RegExp(`'${marker}'`));
  assert.equal(hash('tools/package8-staging-compat-phase-classifier.js'), 'ba97d6ee58a9aa41543f67f58b5d85e68a1374f193916b73b063b39cf1f63c28');
  assert.doesNotMatch(classifier, /console\.log|exception\.message|response\.body/);
});
