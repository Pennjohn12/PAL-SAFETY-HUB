'use strict';
// Applied via NODE_OPTIONS to pnpm and its Node workers. No credentials inherited.
function deny() {
  // Fixed evidence survives callers that replace the thrown cause with
  // "fetch failed". Never emit arguments, hosts, paths, tokens or exceptions.
  try { require('node:fs').writeSync(2, 'P8_FIELD_SDK_GUARD_DENIED\n'); }
  finally { throw new Error('P8_FIELD_SDK_NETWORK_OR_CHILD_DENIED'); }
}
for (const name of ['node:net','node:tls','node:http','node:https','node:http2','node:dgram','node:dns']) {
  const api=require(name);
  for (const key of ['connect','createConnection','request','get','resolve','lookup','createSocket']) {
    if (typeof api[key]==='function') api[key]=deny;
  }
}
require('node:net').Socket.prototype.connect=deny;
for (const key of ['lookup','resolve','resolve4','resolve6']) require('node:dns').promises[key]=deny;
for (const key of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']) require('node:child_process')[key]=deny;
globalThis.fetch=deny;
require('node:module').syncBuiltinESMExports();
