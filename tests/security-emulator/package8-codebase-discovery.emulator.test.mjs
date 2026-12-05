import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const projectId = 'demo-pal-package8-employee-link-codebase';
const endpoint = '127.0.0.1:5008';
const configuredProject = String(process.env.GCLOUD_PROJECT || '');
const configuredEndpoint = String(process.env.PAL_PACKAGE8_FUNCTIONS_EMULATOR_ENDPOINT || '');
const configuredTimeout = String(process.env.FUNCTIONS_DISCOVERY_TIMEOUT || '');
const attempted = configuredProject !== '' || configuredEndpoint !== '' || configuredTimeout !== '';
if (attempted && (configuredProject !== projectId || configuredEndpoint !== endpoint || configuredTimeout !== '30000')) {
  throw new Error('Package 8 source discovery refuses a non-demo project or unexpected Functions endpoint.');
}
const enabled = configuredProject === projectId && configuredEndpoint === endpoint && configuredTimeout === '30000';
const discoveryTimeout = 30000;
if (enabled) process.stdout.write('P8_PHASE DISCOVERY_GUARD\n');

const callableNames = ['approveEmployeeLinkV1', 'createEmployeeLinkPendingV1', 'getMyLinkedEmployeeCenterV2',
  'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1', 'revokeEmployeeLinkV1',
  'submitLinkedEmployeeFieldFormV2'];

test('dedicated Package 8 module discovers and serves exactly seven callables', { skip: !enabled, timeout: 45000 }, async () => {
  const require = createRequire(import.meta.url);
  const exports = require('../../functions-employee-link/index.js');
  assert.deepEqual(Object.keys(exports).sort(), [...callableNames].sort());
  for (const callable of Object.values(exports)) assert.equal(typeof callable, 'function');
  process.stdout.write('P8_PHASE DIRECT_EXPORTS\n');
  process.stdout.write('P8_PHASE FUNCTIONS_POLLING\n');
  const deadline = Date.now() + discoveryTimeout;
  for (const name of callableNames) {
    let passed = false;
    while (Date.now() < deadline && !passed) {
      try {
        const response = await fetch(`http://${endpoint}/${projectId}/us-central1/${name}`, {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"data":{}}'
        });
        const body = await response.json();
        passed = response.status === 401 && body?.error?.status === 'UNAUTHENTICATED'
          && body?.error?.message === 'Authentication required.';
      } catch {}
      if (!passed) await new Promise(resolve => setTimeout(resolve, 250));
    }
    assert.equal(passed, true, `FUNCTION_ENDPOINT_UNREACHABLE ${name}`);
  }
  process.stdout.write('P8_PHASE FUNCTIONS_ENDPOINTS\n');
  process.stdout.write('PACKAGE8_FUNCTIONS_ENDPOINTS_PASS count=7\n');
});
