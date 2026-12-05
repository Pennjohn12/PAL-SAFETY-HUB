'use strict';

const assert = require('node:assert/strict');

function denyNetwork() { throw new Error('Network access is forbidden in disabled discovery.'); }
for (const name of ['node:net', 'node:http', 'node:https', 'node:http2', 'node:dns', 'node:tls', 'node:dgram']) {
  const module = require(name);
  for (const method of ['connect', 'createConnection', 'request', 'get', 'resolve', 'lookup', 'createSocket']) {
    if (typeof module[method] === 'function') module[method] = denyNetwork;
  }
}
require('node:net').Socket.prototype.connect = denyNetwork;
for (const method of ['lookup', 'resolve', 'resolve4', 'resolve6']) {
  if (typeof require('node:dns').promises[method] === 'function') require('node:dns').promises[method] = denyNetwork;
}
globalThis.fetch = denyNetwork;

for (const probe of [
  () => globalThis.fetch('https://registry.npmjs.org/'),
  () => require('node:http2').connect('https://registry.npmjs.org/'),
  () => new (require('node:net').Socket)().connect(443, 'registry.npmjs.org'),
  () => require('node:dns').promises.lookup('registry.npmjs.org'),
]) assert.throws(probe, /Network access is forbidden/);
if (process.argv.length === 3 && process.argv[2] === '--network-selftest') {
  process.stdout.write('P8_CURRENT_SOURCE_NETWORK_GUARD_SELFTEST_PASS\n');
  process.exit(0);
}
if (process.argv.length !== 2) process.exit(2);

const expected = Object.freeze([
  'approveEmployeeLinkV1',
  'createEmployeeLinkPendingV1',
  'getMyLinkedEmployeeCenterV2',
  'relinkEmployeeIdentityV1',
  'resumeMyEmployeeLinkOperationV1',
  'revokeEmployeeLinkV1',
  'submitLinkedEmployeeFieldFormV2',
]);

const functions = require('./index.js');
assert.deepEqual(Object.keys(functions).sort(), expected);
(async () => {
  for (const name of expected) {
    await assert.rejects(functions[name].run({data: {}}), error => error.code === 'unauthenticated');
    await assert.rejects(functions[name].run({auth: {uid: 'synthetic-local-only'}, data: {}}),
      error => error.code === 'failed-precondition' && error.message === 'Employee-link state is not eligible.');
  }
  process.stdout.write('P8_CURRENT_SOURCE_RUNTIME_CHECK_PASS\n');
})().catch(() => { process.exitCode = 1; });
