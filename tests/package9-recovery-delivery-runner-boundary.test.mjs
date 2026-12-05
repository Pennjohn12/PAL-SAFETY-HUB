import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const read = name => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const sha = name => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${name}`, import.meta.url))).digest('hex');
const runnerName = 'tools/package9-factor-transaction-emulator-run.ps1';
const runnerPath = new URL(`../${runnerName}`, import.meta.url).pathname.slice(1);
const pinned = Object.freeze({
  'firebase.package9.recovery-delivery-emulator.json': '352c7f4b7334dd98f81fbd05bc1b7a53a4bccceaa805cd629a2b06ec1d3b2ee9',
  'firestore.package9.factor-demo.rules': '7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-recovery-delivery.emulator.test.mjs': '65da99bc596a2fe76f73672e505533a469ca84409fc313d019317410d8c93a66',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs': '33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'tests/package9-recovery-delivery-emulator-boundary.test.mjs': '8b4737ca86ff85e0083679fc12577dd8320d8983c44b2dd45c7049d281205408',
  'tools/package9-factor-transaction-phase-classifier.js': '6408151dde2e84efae40df10b2f74fb453c1f2a70d8b883f0b400e3ea6ff1d6d',
  'tests/package9-recovery-delivery-classifier.test.cjs': '7c551ee4fcee339fdf4bf0d849c47d1bdedbca698e4fdf421da5910529035d44',
  'functions/privileged-factor-recovery-security-event.js': '8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe',
  'functions/privileged-factor-recovery-recipient-authority.js': 'ccc6db7b45aac1546c1e7318cba5db2ffea1c01e7a5257d43fa0fd31b007656e',
  'functions/privileged-factor-recovery-route-policy.js': 'a92d516daa8305568c2d42c6e050b5fa59cd6749934b2bf71f3214590af17fd8',
  'functions/privileged-factor-recovery-notification-policy.js': '1b00c61e68e4c76ed62eeff88ead917cac33ac8ff9920378285b0e3b0c099bfb',
  'functions/privileged-factor-recovery-notification-content.js': '2c989d1a5a075d7c3a6088d1e8e00d72ea3c0dd28f9207bc10557e8ec8e2b9ac',
  'functions/privileged-factor-recovery-delivery-envelope.js': 'a183eaca9ed896755ddb82d704b1e7256f97f54672ec285801103188ee0a6654',
  'functions/privileged-factor-recovery-pending-envelope-store.js': '93e66f5c994fc80d0e256b6c94273c86058c3b47a3562987431256b06fa80494',
  'functions/privileged-factor-recovery-delivery-job-store.js': '573e64dc34df0e2e145018c487d0406e11aac15058f4be21a66cfa2a8ca94d31',
  'functions/privileged-factor-recovery-transport-contract.js': '47742a7c2ed9409c10c707517c6c07bed596185e2edb4b6d73f863ac3006681d',
  'functions/privileged-factor-recovery-accepted-receipt-store.js': '5d5267c00c3b8e30d78ff667f565727e857ce14e958cb065e27caff1f4cbf90a',
  'functions/privileged-factor-recovery-dispatch-intent-store.js': '36e0ddebb996f6d65fefd1accf5dc845b25ab9b94ee6e18223e65d8019cb5c0a',
  'functions/privileged-factor-recovery-transport-identity.js': '5fb9bfc995f45c75bc70a94d23a02830d80852e474bb05c44a7f0395958fdcd8',
  'functions/privileged-factor-recovery-accepted-receipt-evidence.js': '7886aebbcf0e60d018dc9e690cbf290ebd9b7b5e974a40a2ae29b21853ee8f30',
  'tools/package9-factor-emulator-deps/package.json': 'f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc',
  'tools/package9-factor-emulator-deps/pnpm-lock.yaml': '483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8',
  'tools/package9-factor-firestore-preflight.cjs': '840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
});
const mainRoot = 'C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-recovery-delivery-r01';
const selfRoot = 'C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-recovery-delivery-runner-selftest-r01';
const aclRoot = 'C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-package9-recovery-delivery-runner-acl-failure-r01';
const cleanEnv = () => ({ ...process.env, GCLOUD_PROJECT: '', GOOGLE_CLOUD_PROJECT: '',
  FIREBASE_PROJECT_ID: '', FIREBASE_CONFIG: '', FIRESTORE_EMULATOR_HOST: '' });
const invoke = (args, env = cleanEnv()) => spawnSync('powershell.exe',
  ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', runnerPath, ...args],
  { encoding: 'utf8', timeout: 15_000, windowsHide: true, env });

test('R fixed Q profile pins closure, reviewed transitive bytes, deny rules and isolated ports', () => {
  const runner = read(runnerName);
  for (const [name, digest] of Object.entries(pinned)) {
    assert.equal(sha(name), digest, name);
    assert.ok(runner.includes(name), name);
    assert.ok(runner.includes(digest), name);
  }
  for (const value of ['dcba9da488358ac5dcf237f61be9d5614d9c41ee',
    '5570ab9ad4a9631f976f0c210d31d793f11aeb91', 'demo-pal-package9-recovery-delivery',
    '127.0.0.1:8091', '4411', '9150', '8285', "'--only','firestore'",
    'Require-OwnedFile $staticBoundary', 'Set-FixedRunEnvironment $project $emulatorHost', 'Require-QInheritedEnvironment',
    'Initialize-SecureWorkspace', 'Remove-ExactArtifacts', 'Stop-ExactTree', 'Wait-CopyTasks',
    '201096952', '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f']) {
    assert.ok(runner.includes(value), value);
  }
  const config = JSON.parse(read('firebase.package9.recovery-delivery-emulator.json'));
  assert.deepEqual(config.emulators.firestore, { host: '127.0.0.1', port: 8091 });
  assert.deepEqual(config.emulators.hub, { host: '127.0.0.1', port: 4411 });
  assert.equal(config.emulators.ui.enabled, false);
  assert.equal(Object.hasOwn(config.emulators, 'functions'), false);
  assert.equal(Object.hasOwn(config.emulators, 'auth'), false);
  assert.equal(Object.hasOwn(config.emulators, 'storage'), false);
});

test('R keeps closed switch selection and original factor default with bounded fixed diagnostics', () => {
  const runner = read(runnerName);
  assert.match(runner, /^param\(\[switch\]\$SelfTest, \[switch\]\$AclFailureSelfTest, \[switch\]\$RecoveryDelivery, \[switch\]\$SmsCallback, \[switch\]\$SmsReservation\)/);
  for (const value of ['demo-pal-package9-factor-transactions', '127.0.0.1:8087',
    'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_PASS', 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_PASS',
    'PACKAGE9_RECOVERY_DELIVERY_EMULATOR_PASS', 'PACKAGE9_RECOVERY_DELIVERY_CLEANUP_PASS',
    "'recovery-delivery'", 'DIAG_Q_PHASE=', '# skipped 0']) assert.ok(runner.includes(value), value);
  assert.doesNotMatch(runner.split('\n')[0], /\[string\]\$Project|\[string\]\$Config|\[string\]\$Command/i);
  assert.doesNotMatch(runner, /firebase deploy|firebase login|pal-safety-hub-staging/i);
  assert.doesNotMatch(runner, /Stop-Process\s+-Name|taskkill|Get-Process\s+\*/i);
  assert.match(runner, /if \(\$workspaceCreated\) \{ Remove-ExactArtifacts \}/);
});

test('R Q mode preserves a pre-existing main or self-test root byte-for-byte', () => {
  for (const [root, args, marker] of [
    [mainRoot, ['-RecoveryDelivery'], 'PACKAGE9_RECOVERY_DELIVERY_EMULATOR_FAIL'],
    [selfRoot, ['-RecoveryDelivery', '-SelfTest'], 'PACKAGE9_RECOVERY_DELIVERY_RUNNER_SELFTEST_FAIL']
  ]) {
    assert.equal(fs.existsSync(root), false, root);
    fs.mkdirSync(root);
    const sentinel = `${root}\\sentinel.bin`, bytes = Buffer.from([0, 1, 2, 127, 255]);
    fs.writeFileSync(sentinel, bytes, { flag: 'wx' });
    try {
      const result = invoke(args);
      assert.equal(result.status, 1, result.stderr);
      assert.ok(result.stdout.includes(marker));
      assert.equal(result.stderr, '');
      assert.deepEqual(fs.readFileSync(sentinel), bytes);
    } finally {
      fs.unlinkSync(sentinel);
      fs.rmdirSync(root);
    }
  }
});

test('R Q mode refuses wrong inherited host or project before workspace or CLI initialization', () => {
  for (const inherited of [{ FIRESTORE_EMULATOR_HOST: '127.0.0.1:9999' },
    { GCLOUD_PROJECT: 'wrong-project' }, { FIREBASE_CONFIG: '{"projectId":"wrong-project"}' }]) {
    assert.equal(fs.existsSync(mainRoot), false);
    const result = invoke(['-RecoveryDelivery'], { ...cleanEnv(), ...inherited });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout, /DIAG_RUNNER_STAGE=TEMP_ABSENCE/);
    assert.match(result.stdout, /DIAG_RUNNER_REASON=PROVENANCE/);
    assert.match(result.stdout, /PACKAGE9_RECOVERY_DELIVERY_EMULATOR_FAIL/);
    assert.equal(fs.existsSync(mainRoot), false);
  }
});

test('R Q mode reuses the existing bounded process self-test under its own literal root', () => {
  assert.equal(fs.existsSync(selfRoot), false);
  const result = invoke(['-RecoveryDelivery', '-SelfTest']);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'PACKAGE9_RECOVERY_DELIVERY_RUNNER_SELFTEST_PASS');
  assert.equal(result.stderr, '');
  assert.equal(fs.existsSync(selfRoot), false);
  assert.equal(fs.existsSync(aclRoot), false);
  const aclResult = invoke(['-RecoveryDelivery', '-AclFailureSelfTest']);
  assert.equal(aclResult.status, 0, aclResult.stderr);
  assert.equal(aclResult.stdout.trim(), 'PACKAGE9_RECOVERY_DELIVERY_ACL_FAILURE_SELFTEST_PASS');
  assert.equal(aclResult.stderr, '');
  assert.equal(fs.existsSync(aclRoot), false);
});
