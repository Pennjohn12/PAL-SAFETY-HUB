'use strict';
// Defense in depth, not an OS network sandbox. pnpm also receives --offline.
function deny() { throw new Error('P8_SCRIPT_POLICY_EXTERNAL_IO_DENIED'); }
for (const name of ['net', 'tls', 'http', 'https', 'http2', 'dns', 'dgram']) {
  const api = require('node:' + name);
  for (const key of ['connect', 'createConnection', 'request', 'get', 'resolve', 'lookup', 'createSocket']) {
    if (typeof api[key] === 'function') api[key] = deny;
  }
}
require('node:net').Socket.prototype.connect = deny;
for (const key of ['lookup', 'resolve', 'resolve4', 'resolve6']) require('node:dns').promises[key] = deny;
for (const key of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) require('node:child_process')[key] = deny;
globalThis.fetch = deny;
