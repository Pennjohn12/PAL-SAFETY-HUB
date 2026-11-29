import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const sha = path => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${path}`, import.meta.url))).digest('hex');
const expected = Object.freeze({
  'firebase.package8.codebase-emulator.json': 'e451da4216b01927b3c850e1de428753ba0bfc636a78bc8b0cd82a2aacefd58d',
  'functions-employee-link/.env.demo-pal-package8-employee-link-codebase': '6e6ef1af6b6f11382afa42347db399480b6d11641ddc337266cf5573ed398c35',
  'functions-employee-link/package.json': '3b4a250bd93bb5914bae98787c229db748282018f7965ea90935e0391936f4ff',
  'functions-employee-link/pnpm-lock.yaml': '10bcff52da7570e704f7be23f209fdfd45e71cceae749f671050947497c82867',
  'functions-employee-link/index.js': '76058751a5594f20b5d362715a13c9a48163a3cedfb0e2f4710f748cdd034852',
  'functions-employee-link/endpoint-handlers.js': '681ff47dee94631ce025a7cc7af0e530eb5c9c52a1e7b4d8e4d245a8d1dcc87b',
  'functions-employee-link/callable-error.js': '53c212f40e2e7137f0d0fe14b6d7bf86a9b58e3f7000a7b3b4c1cddde199d2aa',
  'functions-employee-link/employee-link-policy.js': '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f',
  'functions-employee-link/employee-link-transaction-adapter.js': 'f5ffce29d1ba5e72bed1db7e472bd7f7a264f95830093f2c6360e5922066f33d',
  'functions-employee-link/employee-link-production-binding.js': '67bc262fbb5fc16557cc19ed337999b84590326bfb88902e5121cd711d6f591c',
  'functions-employee-link/employee-link-service.js': '5b40091b46eec34a4fd2da68a795af0540cd41755ba9b6bdbd17eccab6b46eec',
  'firestore.rules': '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7',
  'storage.rules': '997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730',
  'tests/security-emulator/package8-codebase-discovery.emulator.test.mjs': 'cef0f3904af3baad772cfacf81195a148d56b8dd3ab9b71e2b55a0efccd6ddde',
  'tests/security-emulator/package8-browser-denials.emulator.test.mjs': '7d60420aa4da3fd61ab0132db0d227eef00a5413015345dfd5d841d293fa9c41',
  'tools/package8-demo-phase-classifier.js': 'd7f44bdc3258db25d1f4786be483c717bcf3993ad49c9cfd53ac347f07de0112',
  'tests/package8-phase-reporter-fixture.mjs': '952abfbfc4ce630bf30d33650e6d9ff358ce71270047bbaeb072ab58d14c56bc',
  'tests/package8-main-process-fixture.mjs': '07a7a72176ff1fa1e48c1ca95a936ad5140d5f3473fd7e21550a2d3fcbdf63e4'
});

test('Package 8 demo boundary pins every reviewed source rules and test artifact', () => {
  for (const [path, digest] of Object.entries(expected)) assert.equal(sha(path), digest, path);
});

test('demo config is exact isolated and cannot select a live Firebase project', () => {
  const config = JSON.parse(read('firebase.package8.codebase-emulator.json'));
  assert.deepEqual(Object.keys(config), ['functions', 'firestore', 'storage', 'emulators']);
  assert.equal(config.functions.length, 1);
  assert.equal(config.functions[0].source, 'functions-employee-link');
  assert.equal(config.functions[0].codebase, 'employee-link-v1');
  assert.equal(config.functions[0].runtime, 'nodejs22');
  assert.deepEqual(Object.keys(config.emulators).sort(), ['firestore', 'functions', 'hub', 'singleProjectMode', 'storage', 'ui'].sort());
  assert.deepEqual([config.emulators.functions.port, config.emulators.firestore.port,
    config.emulators.storage.port, config.emulators.hub.port], [5008, 8088, 9198, 4408]);
  const demoSurface = [read('firebase.package8.codebase-emulator.json'),
    read('functions-employee-link/.env.demo-pal-package8-employee-link-codebase'),
    read('tests/security-emulator/package8-codebase-discovery.emulator.test.mjs'),
    read('tests/security-emulator/package8-browser-denials.emulator.test.mjs')].join('\n');
  assert.match(demoSurface, /demo-pal-package8-employee-link-codebase/);
  assert.doesNotMatch(demoSurface, /pal-safety-hub-staging|pal-safety-hub-production|firebase (?:deploy|login)|--project\s+(?!demo-)/i);
});

test('discovery and rules tests guard before SDK/module initialization and prohibit expanded surfaces', () => {
  const discovery = read('tests/security-emulator/package8-codebase-discovery.emulator.test.mjs');
  const denials = read('tests/security-emulator/package8-browser-denials.emulator.test.mjs');
  assert.ok(discovery.indexOf("require('../../functions-employee-link/index.js')") > discovery.indexOf('if (attempted'));
  assert.ok(denials.indexOf('environment = await initializeTestEnvironment') > denials.indexOf('if (attempted'));
  assert.match(discovery, /127\.0\.0\.1:5008/);
  assert.match(discovery, /FUNCTIONS_DISCOVERY_TIMEOUT/);
  assert.match(discovery, /PACKAGE8_FUNCTIONS_ENDPOINTS_PASS count=7/);
  assert.equal((discovery.match(/UNAUTHENTICATED/g) || []).length, 1);
  assert.match(denials, /127\.0\.0\.1:8088/);
  assert.match(denials, /127\.0\.0\.1:9198/);
  for (const collection of ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit']) {
    assert.ok(denials.includes(collection), collection);
  }
  assert.doesNotMatch(discovery + denials, /auth emulator|functions deploy|firebase login|listUsers|memberEmails|foremanEmails/i);
});

test('seven exports share the no-default demo-only identity and no secret surface', () => {
  const index = read('functions-employee-link/index.js');
  const env = read('functions-employee-link/.env.demo-pal-package8-employee-link-codebase').trim();
  assert.equal((index.match(/^exports\.[A-Za-z0-9_]+\s*=\s*callable\(/gm) || []).length, 7);
  assert.match(index, /defineString\('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'\)/);
  assert.doesNotMatch(index, /defineSecret|process\.env|default.*service.?account/i);
  assert.equal(env, 'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT=package8-demo-runtime@demo-pal-package8-employee-link-codebase.iam.gserviceaccount.com\nPAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled');
  assert.doesNotMatch(env, /pal-safety-hub-staging|palcorp\.com/i);
});

test('retained Package 6 and Package 7 browser denial markers remain present', () => {
  const firestore = read('firestore.rules');
  const storage = read('storage.rules');
  for (const marker of ['userAccessGrants', 'accountAdminOperations', 'accountAdminAudit', 'accountAdminRecoveryAudit']) {
    assert.ok(firestore.includes(`match /${marker}/`), marker);
  }
  assert.match(storage, /match \/quarantine\/newHireIntakes\/\{intakeId\}\/\{folder\}\/\{fileName\}/);
  assert.match(storage, /allow read, write, delete: if false;/);
});

test('runner uses only the exact reviewed standalone CLI and bounded temporary paths', () => {
  const runner = read('tools/package8-demo-codebase-run.ps1');
  assert.match(runner, /Google\.FirebaseCLI_Microsoft\.Winget\.Source_8wekyb3d8bbwe\\firebase\.exe/);
  assert.match(runner, /229046258/);
  assert.match(runner, /c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8/);
  assert.match(runner, /\$version -ne '14\.11\.0'/);
  assert.doesNotMatch(runner, /Get-Command|winget\s|npm\s+(?:install|update)|pnpm\s+(?:install|update)|firebase\.cmd/i);
  assert.match(runner, /codex-primary-runtime\\dependencies\\node\\bin\\node\.exe/);
  assert.match(runner, /92825416/);
  assert.match(runner, /3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237/);
  assert.match(runner, /STATIC_BOUNDARY_HASH_MISMATCH/);
  assert.match(runner, /Invoke-BoundedMainProcess \$cli \$arguments \$tempRoot \$stdoutPath \$stderrPath 180000/);
  assert.match(runner, /Failed to load function definition from source\|Timeout after/);
  assert.match(runner, /emulator-stdout\.log/);
  assert.match(runner, /emulator-stderr\.log/);
  assert.match(runner, /DIAG_DISCOVERY=SOURCE_LOAD_FAILURE/);
  assert.match(runner, /--test-concurrency=1/);
  assert.match(runner, /--test-reporter=tap/);
  assert.match(runner, /package8-demo-phase-classifier\.js/);
  assert.match(runner, /DIAG_FAILURE_PHASE=\$phase/);
  assert.match(runner, /ClassifierInvocationSelfTest/);
  assert.match(runner, /Invoke-BoundedClassifier/);
  assert.match(runner, /CLASSIFIER_INPUT_INVALID/);
  assert.match(runner, /CLASSIFIER_TIMEOUT/);
  assert.match(runner, /CLASSIFIER_NONZERO/);
  assert.match(runner, /CLASSIFIER_OUTPUT_INVALID/);
  assert.match(runner, /2097152/);
  assert.match(runner, /\$null = \$child\.Handle/);
  assert.match(runner, /MainProcessInvocationSelfTest/);
  assert.match(runner, /Invoke-BoundedMainProcess/);
  assert.match(runner, /ProcessStartInfo/);
  assert.match(runner, /ConvertTo-WindowsCommandLineArgument/);
  assert.match(runner, /\$null = \$process\.Handle/);
  assert.match(runner, /\$process\.Refresh\(\)/);
  assert.match(runner, /PACKAGE8_DEMO_EXIT_\$mainExitCode/);
  assert.match(runner, /SelfTestFailBeforeStart/);
  assert.match(runner, /SelfTestFailAfterStart/);
  assert.match(runner, /\$processStarted = \$false/);
  assert.match(runner, /\$processCompleted = \$false/);
  assert.match(runner, /if \(\$processStarted -and -not \$processCompleted\)/);
  assert.match(runner, /MAIN_PROCESS_STREAM_DRAIN_FAILED/);
  assert.match(runner, /Get-ExactDescendantProcessIds/);
  assert.match(runner, /Get-CimInstance -ClassName Win32_Process/);
  assert.match(runner, /Stop-ExactProcessTree \$process\.Id/);
  assert.match(runner, /PROCESS_TREE_TERMINATION_FAILED/);
  assert.match(runner, /PROCESS_TREE_SELF_TEST_PASS/);
  assert.doesNotMatch(runner, /Stop-Process\s+-Name|taskkill|Get-Process\s+\*/i);
  assert.doesNotMatch(runner, /Tee-Object|Write-Output\s+\$combined|Get-Content.*Write-Output/i);
  for (const port of ['5008', '8088', '9198', '4408', '9150', '8285']) assert.ok(runner.includes(port), port);
});
