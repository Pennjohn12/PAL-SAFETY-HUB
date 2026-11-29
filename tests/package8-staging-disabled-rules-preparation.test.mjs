import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256').update(read(path)).digest('hex');
const expected = Object.freeze({
  'functions-employee-link/index.js': '76058751a5594f20b5d362715a13c9a48163a3cedfb0e2f4710f748cdd034852',
  'functions-employee-link/guarded-dispatch.js': '3b4794a18ea5a095ba5a274ebf23b168894ad6c8b63858116183828e62eddf00',
  'functions-employee-link/activation-mode.js': '156b286eeefea0545a256f9c791359313e7b71c7a696419f80f61ea31bc20702',
  'functions-employee-link/.env.pal-safety-hub-staging': 'f4f412a580f7d681f1e3ef3d901c52967b3d85f5e11d11f40b2e72b72bc681c3',
  'firebase.package8.staging-rules-emulator.json': '031e438a60569f4014d0c4191745075a2b2e07e8db7c82c7c0bb1a75240229da',
  'tests/security-emulator/package8-browser-denials.emulator.test.mjs': '7d60420aa4da3fd61ab0132db0d227eef00a5413015345dfd5d841d293fa9c41',
  'firestore.staging.rules': '6c3e61d5f93dabafc469bde319906be4ef3c75b415671d755f5d11261e6f225e',
  'storage.staging.rules': 'f0f5c0a597d1903b0e68ba7233f5d81cf135672f9e489346514f37fc3e6679c4',
});

test('disabled Staging source and exact deployable rules are hash pinned', () => {
  for (const [path, digest] of Object.entries(expected)) assert.equal(sha(path), digest, path);
  const index = read('functions-employee-link/index.js');
  assert.match(index, /defineString\('PAL_EMPLOYEE_LINK_ACTIVATION_MODE'\)/);
  assert.match(index, /createGuardedDispatch/);
  const dispatch = read('functions-employee-link/guarded-dispatch.js');
  assert.ok(dispatch.indexOf('if (!request?.auth?.uid)') < dispatch.indexOf('readActivationMode()'));
  assert.ok(dispatch.indexOf('requireEmployeeLinkActivation(readActivationMode())') < dispatch.indexOf('handlers[name](request)'));
  assert.match(read('functions-employee-link/.env.pal-safety-hub-staging'), /PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled/);
});

test('exact Staging rules demo boundary is isolated and Firestore Storage only', () => {
  const config = JSON.parse(read('firebase.package8.staging-rules-emulator.json'));
  assert.equal(config.firestore.rules, 'firestore.staging.rules');
  assert.equal(config.storage.rules, 'storage.staging.rules');
  assert.deepEqual(Object.keys(config.emulators).sort(), ['firestore', 'hub', 'singleProjectMode', 'storage', 'ui'].sort());
  assert.equal(config.emulators.firestore.port, 8089);
  assert.equal(config.emulators.storage.port, 9199);
  assert.equal(config.emulators.hub.port, 4409);
  assert.equal(config.emulators.ui.enabled, false);
  const matrix = read('tests/security-emulator/package8-browser-denials.emulator.test.mjs');
  assert.match(matrix, /demo-pal-package8-staging-rules/);
  assert.match(matrix, /127\.0\.0\.1:8089/);
  assert.match(matrix, /127\.0\.0\.1:9199/);
});

test('existing Staging protections remain and Package 8 namespaces are explicit denials', () => {
  const firestore = read('firestore.staging.rules');
  const storage = read('storage.staging.rules');
  assert.match(firestore, /match \/users\/\{userId\}/);
  assert.match(firestore, /match \/projects\/\{projectId\}/);
  assert.match(firestore, /match \/\{document=\*\*\}/);
  assert.match(storage, /match \/\{allPaths=\*\*\}/);
  for (const name of ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit']) {
    assert.match(firestore, new RegExp(`match /${name}/`));
    assert.match(storage, new RegExp(`match /${name}/`));
  }
});
