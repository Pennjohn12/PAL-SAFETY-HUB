import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// The direct Cloud Functions route must serve the same callable protocol.
// Use a demo project and anonymous requests; never load user credentials.
process.env.GCLOUD_PROJECT = 'demo-pal-package8-framework';
process.env.GOOGLE_CLOUD_PROJECT = process.env.GCLOUD_PROJECT;
process.env.FIREBASE_CONFIG = JSON.stringify({ projectId: process.env.GCLOUD_PROJECT });
process.env.PAL_EMPLOYEE_LINK_ACTIVATION_MODE = 'disabled';
process.env.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT = 'unused@demo-pal-package8-framework.iam.gserviceaccount.com';
delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
delete process.env.FIREBASE_AUTH_EMULATOR_HOST;
delete process.env.FUNCTIONS_EMULATOR;
const require = createRequire(new URL('../functions-employee-link/index.js', import.meta.url));
const root = fileURLToPath(new URL('../functions-employee-link/', import.meta.url));
const framework = fileURLToPath(new URL('../functions-employee-link/node_modules/@google-cloud/functions-framework/build/src/', import.meta.url));
const { getUserFunction } = require(framework + 'loader.js');
const { getServer } = require(framework + 'server.js');
const { parseOptions } = require(framework + 'options.js');
const names = ['createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
  'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1', 'getMyLinkedEmployeeCenterV2',
  'submitLinkedEmployeeFieldFormV2'];

test('direct Functions Framework discovers exactly the seven callable exports', () => {
  assert.deepEqual(Object.keys(require(root + 'index.js')).sort(), [...names].sort());
});

for (const name of names) {
  test(`${name}: direct HTTP transport preserves anonymous denial and CORS`, { timeout: 10000 }, async () => {
    const loaded = await getUserFunction(root, name, 'http');
    assert.ok(loaded);
    assert.equal(loaded.signatureType, 'http');
    const server = getServer(loaded.userFunction, { ...parseOptions([], {}), signatureType: 'http', timeoutMilliseconds: 5000 });
    try {
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
      const url = `http://127.0.0.1:${server.address().port}/`;
      const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
        body: '{"data":{}}', signal: AbortSignal.timeout(3000) });
      assert.equal(response.status, 401);
      assert.deepEqual(await response.json(), { error: { message: 'Authentication required.', status: 'UNAUTHENTICATED' } });
      const cors = await fetch(url, { method: 'OPTIONS', headers: {
        origin: 'https://demo.invalid', 'access-control-request-method': 'POST',
        'access-control-request-headers': 'content-type,authorization'
      }, signal: AbortSignal.timeout(3000) });
      assert.equal(cors.status, 204);
      assert.equal(cors.headers.get('access-control-allow-origin'), 'https://demo.invalid');
      await assert.rejects(loaded.userFunction.run({ auth: { uid: 'synthetic-local-only' }, data: {} }),
        e => e.code === 'failed-precondition' && e.message === 'Employee-link state is not eligible.');
    } finally {
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
    }
  });
}
