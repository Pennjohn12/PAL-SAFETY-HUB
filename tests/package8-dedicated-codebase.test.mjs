import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { requireEmployeeLinkActivation } = require('../functions-employee-link/activation-mode.js');
const { createGuardedDispatch } = require('../functions-employee-link/guarded-dispatch.js');

const read = path => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const bytes = path => fs.readFileSync(new URL(`../${path}`, import.meta.url));
const sha = path => crypto.createHash('sha256').update(bytes(path)).digest('hex');

test('dedicated Firebase config and package are isolated and minimal', () => {
  const config = JSON.parse(read('firebase.employee-link.staging.json'));
  assert.equal(config.functions.length, 1);
  assert.equal(config.functions[0].source, 'functions-employee-link');
  assert.equal(config.functions[0].codebase, 'employee-link-v1');
  assert.equal(config.functions[0].runtime, 'nodejs22');
  const pkg = JSON.parse(read('functions-employee-link/package.json'));
  assert.equal(pkg.engines.node, '22');
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['@google-cloud/functions-framework', 'firebase-admin', 'firebase-functions']);
  assert.match(read('functions-employee-link/pnpm-workspace.yaml'), /overrides:\s+qs: 6\.16\.1\s+uuid: 11\.1\.1/);
  assert.equal((read('functions-employee-link/pnpm-lock.yaml').match(/qs@6\.16\.1:/g) || []).length, 2);
  assert.doesNotMatch(read('functions-employee-link/pnpm-lock.yaml'), /qs@6\.(?:15\.3|16\.0):/);
  assert.equal('preinstall' in (pkg.scripts || {}), false);
  assert.equal('install' in (pkg.scripts || {}), false);
  assert.equal('postinstall' in (pkg.scripts || {}), false);
  assert.ok(read('functions-employee-link/pnpm-lock.yaml').includes('lockfileVersion'));
  assert.equal(read('functions-employee-link/.env.pal-safety-hub-staging').trim(),
    'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT=pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com\nPAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled');
});

test('dedicated index exports exactly seven reviewed callables and no secret or unrelated surface', () => {
  const source = read('functions-employee-link/index.js');
  const exports = [...source.matchAll(/^exports\.([A-Za-z0-9_]+)\s*=/gm)].map(match => match[1]).sort();
  assert.deepEqual(exports, ['approveEmployeeLinkV1', 'createEmployeeLinkPendingV1', 'getMyLinkedEmployeeCenterV2',
    'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1', 'revokeEmployeeLinkV1',
    'submitLinkedEmployeeFieldFormV2'].sort());
  assert.doesNotMatch(source, /defineSecret|Resend|OpenAI|Twilio|scheduler|public-intake|Package 6/i);
  assert.match(source, /defineString\('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'\)/);
  assert.match(source, /defineString\('PAL_EMPLOYEE_LINK_ACTIVATION_MODE'\)/);
  assert.match(source, /serviceAccount:\s*EMPLOYEE_LINK_SERVICE_ACCOUNT/);
  assert.match(source, /createGuardedDispatch/);
  const dispatch = read('functions-employee-link/guarded-dispatch.js');
  assert.ok(dispatch.indexOf('if (!request?.auth?.uid)') < dispatch.indexOf('readActivationMode()'));
  assert.ok(dispatch.indexOf('requireEmployeeLinkActivation(readActivationMode())') < dispatch.indexOf('handlers[name](request)'));
  assert.equal((source.match(/exports\.[A-Za-z0-9_]+\s*=\s*callable\(/g) || []).length, 7);
  assert.doesNotMatch(source, /process\.env|default.*service.?account/i);
});

test('disabled activation fails before any callable dependency can run', () => {
  for (const mode of [undefined, '', 'disabled', 'DISABLED', 'pending']) {
    assert.throws(() => requireEmployeeLinkActivation(mode), error =>
      error.code === 'failed-precondition' && error.message === 'Employee linking is not enabled.');
  }
  assert.doesNotThrow(() => requireEmployeeLinkActivation('enabled'));
});

test('all seven guarded callables deny before handler dependencies while disabled', async () => {
  const names = ['createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
    'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1', 'getMyLinkedEmployeeCenterV2',
    'submitLinkedEmployeeFieldFormV2'];
  for (const mode of [undefined, '', 'disabled', 'malformed']) {
    let modeReads = 0;
    let handlerCalls = 0;
    const handlers = Object.fromEntries(names.map(name => [name, async () => { handlerCalls++; }]));
    const dispatch = createGuardedDispatch({ handlers, readActivationMode: () => { modeReads++; return mode; } });
    for (const name of names) await assert.rejects(dispatch(name, { auth: { uid: 'actor' } }),
      error => error.code === 'failed-precondition' && error.message === 'Employee linking is not enabled.');
    assert.equal(modeReads, names.length);
    assert.equal(handlerCalls, 0);
  }
  let modeReads = 0;
  const dispatch = createGuardedDispatch({ handlers: {}, readActivationMode: () => { modeReads++; return 'enabled'; } });
  await assert.rejects(dispatch(names[0], {}), error => error.code === 'unauthenticated');
  assert.equal(modeReads, 0);
});

test('deployment copies remain byte-identical to reviewed canonical modules', () => {
  const pairs = [['employee-link-policy.js', '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f'],
    ['employee-link-transaction-adapter.js', 'f5ffce29d1ba5e72bed1db7e472bd7f7a264f95830093f2c6360e5922066f33d'],
    ['employee-link-service.js', '5b40091b46eec34a4fd2da68a795af0540cd41755ba9b6bdbd17eccab6b46eec']];
  for (const [name, expected] of pairs) {
    assert.equal(sha(`functions/${name}`), expected, name);
    assert.deepEqual(bytes(`functions-employee-link/${name}`), bytes(`functions/${name}`), name);
  }
  assert.equal(sha('functions-employee-link/employee-link-production-binding.js'),
    '67bc262fbb5fc16557cc19ed337999b84590326bfb88902e5121cd711d6f591c');
  assert.notDeepEqual(bytes('functions-employee-link/employee-link-production-binding.js'),
    bytes('functions/employee-link-production-binding.js'));
});

test('Firestore and Storage deny every Package 8 server namespace to browsers', () => {
  for (const rules of [read('firestore.rules'), read('storage.rules')]) {
    for (const collection of ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit']) {
      const start = rules.indexOf(`match /${collection}/`);
      assert.notEqual(start, -1, collection);
      assert.match(rules.slice(start, start + 180), /allow read, write(?:, delete)?: if false;/);
    }
  }
});

test('dedicated source has no wiring to retained codebases or compatibility authority', () => {
  const all = fs.readdirSync(new URL('../functions-employee-link/', import.meta.url))
    .filter(name => name.endsWith('.js')).map(name => read(`functions-employee-link/${name}`)).join('\n');
  assert.doesNotMatch(all, /memberEmails|foremanEmails|newest|listUsers|automatic.?link|migration/i);
  assert.doesNotMatch(read('functions/index.js'), /functions-employee-link|createEmployeeLinkPendingV1|approveEmployeeLinkV1/);
});
