import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const names = ['createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
  'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1', 'getMyLinkedEmployeeCenterV2',
  'submitLinkedEmployeeFieldFormV2'];

test('module discovery binds all seven exports to bounded resources and disabled dispatch', async () => {
  let dependencyCalls = 0;
  const serviceAccount = { value: () => 'dedicated-test-identity' };
  const recorded = [];
  const context = { exports: {}, require: name => {
    if (name === 'firebase-admin') return { apps: [1] };
    if (name === 'firebase-functions/params') return { defineString: key => {
      if (key === 'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT') return serviceAccount;
      assert.equal(key, 'PAL_EMPLOYEE_LINK_ACTIVATION_MODE');
      return { value: () => 'disabled' };
    } };
    if (name === 'firebase-functions/v2/https') return {
      onCall: (options, handler) => { recorded.push(options); return handler; },
      HttpsError: class extends Error { constructor(code, message) { super(message); this.code = code; } }
    };
    if (name === './employee-link-production-binding') return { createEmployeeLinkProductionBinding: () => ({}) };
    if (name === './employee-link-service') return { createEmployeeLinkService: () => ({}) };
    if (name === './endpoint-handlers') return { createEndpointHandlers: () => Object.fromEntries(names.map(n => [n, async () => { dependencyCalls++; }])) };
    return require('../functions-employee-link/' + name.slice(2) + '.js');
  } };
  vm.runInNewContext(fs.readFileSync(new URL('../functions-employee-link/index.js', import.meta.url), 'utf8'), context);
  assert.deepEqual(Object.keys(context.exports), names);
  assert.equal(recorded.length, 7);
  for (const options of recorded) {
    assert.equal(options.serviceAccount, serviceAccount);
    assert.deepEqual(JSON.parse(JSON.stringify({ ...options, serviceAccount: undefined })), {
      region: 'us-central1', timeoutSeconds: 30, memory: '256MiB', minInstances: 0,
      maxInstances: 1, concurrency: 1, cpu: 1
    });
  }
  for (const name of names) {
    await assert.rejects(context.exports[name]({}), e => e.code === 'unauthenticated');
    await assert.rejects(context.exports[name]({ auth: { uid: 'synthetic-test' } }),
      e => e.code === 'failed-precondition' && e.message === 'Employee-link state is not eligible.');
  }
  assert.equal(dependencyCalls, 0);
});
