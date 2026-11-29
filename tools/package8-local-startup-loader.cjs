'use strict';
// Local JS-level I/O guard, not an OS sandbox or a Linux/container reproduction.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const ROOT = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate';
const LOADER = ROOT + '/node_modules/@google-cloud/functions-framework/build/src/loader.js';
const LOADER_SHA = '9431437bfccf0266072611f30dec318ace4fb7f4724961d0f8404a21a60b7671';
const PROJECT = 'demo-pal-p8-local-startup';
const TARGET = 'revokeEmployeeLinkV1';

function category(text) {
  if (text.includes('P8_LOCAL_IO_DENIED')) return 'IO_DENIED';
  if (text.includes('Cannot find module') || text.includes('ERR_MODULE_NOT_FOUND')) return 'MODULE_LOAD';
  if (text.includes('SyntaxError')) return 'SYNTAX';
  return 'UNCLASSIFIED';
}
function installGuards() {
  let denied = 0;
  const deny = () => { denied++; throw new Error('P8_LOCAL_IO_DENIED'); };
  for (const name of ['net', 'tls', 'http', 'https', 'http2', 'dgram', 'dns']) {
    const api = require('node:' + name);
    for (const key of ['connect', 'createConnection', 'request', 'get', 'resolve', 'lookup', 'createSocket']) {
      if (typeof api[key] === 'function') api[key] = deny;
    }
  }
  require('node:net').Socket.prototype.connect = deny;
  require('node:net').Server.prototype.listen = deny;
  require('node:dgram').Socket.prototype.bind = deny;
  require('node:dgram').Socket.prototype.send = deny;
  const dns = require('node:dns');
  for (const api of [dns, dns.promises, dns.Resolver.prototype, dns.promises.Resolver.prototype]) {
    for (const key of Object.getOwnPropertyNames(api)) {
      if (/^(lookup|resolve|reverse|setServers)/.test(key) && typeof api[key] === 'function') api[key] = deny;
    }
  }
  for (const key of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
    require('node:child_process')[key] = deny;
  }
  require('node:worker_threads').Worker = class { constructor() { deny(); } };
  globalThis.fetch = deny;
  if (typeof globalThis.WebSocket === 'function') globalThis.WebSocket = class { constructor() { deny(); } };
  return { deny, count: () => denied, reset: () => { denied = 0; } };
}
function guardProbes(guard) {
  for (const probe of [
    () => fetch('https://example.invalid/'),
    () => require('node:https').request('https://example.invalid/'),
    () => require('node:http2').connect('https://example.invalid/'),
    () => new (require('node:net').Socket)().connect(443, 'example.invalid'),
    () => require('node:net').createServer().listen(0),
    () => require('node:dns').promises.lookup('example.invalid'),
    () => require('node:child_process').spawn('unused'),
    () => new (require('node:worker_threads').Worker)('unused'),
  ]) assert.throws(probe, /P8_LOCAL_IO_DENIED/);
  assert.equal(guard.count(), 8);
  guard.reset();
}
function checkEnvironment() {
  assert.equal(process.version, 'v22.23.2');
  assert.equal(process.env.GCLOUD_PROJECT, PROJECT);
  assert.equal(process.env.GOOGLE_CLOUD_PROJECT, PROJECT);
  assert.equal(process.env.FIREBASE_CONFIG, JSON.stringify({projectId: PROJECT}));
  assert.equal(process.env.PAL_EMPLOYEE_LINK_ACTIVATION_MODE, 'disabled');
  assert.equal(process.env.PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT, `pal-demo@${PROJECT}.iam.gserviceaccount.com`);
  assert.equal(process.env.FUNCTION_TARGET, TARGET);
  assert.equal(process.env.GOOGLE_APPLICATION_CREDENTIALS, path.join(process.env.HOME, 'absent-credentials.json'));
  assert.equal(fs.existsSync(process.env.GOOGLE_APPLICATION_CREDENTIALS), false);
  for (const key of Object.keys(process.env)) {
    assert.ok(!/TOKEN|PASSWORD|PRIVATE_KEY|PROXY|NODE_OPTIONS|NODE_PATH|EMULATOR/i.test(key));
  }
}
function guardFileReads(guard) {
  const prefix = path.resolve(ROOT).toLowerCase() + path.sep;
  function checked(value) {
    if (typeof value !== 'string' && !Buffer.isBuffer(value) && !(value instanceof URL)) return guard.deny();
    const resolved = path.resolve(value instanceof URL ? require('node:url').fileURLToPath(value) : String(value)).toLowerCase();
    if (!resolved.startsWith(prefix) && resolved !== prefix.slice(0, -1)) return guard.deny();
  }
  for (const key of ['readFileSync', 'readFile', 'createReadStream']) {
    const original = fs[key]; fs[key] = function(value, ...args) { checked(value); return original.call(this, value, ...args); };
  }
  const read = fs.promises.readFile.bind(fs.promises);
  fs.promises.readFile = async (value, ...args) => { checked(value); return read(value, ...args); };
  // No application or dependency writes are part of module loading.
  for (const key of ['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream',
    'unlink', 'unlinkSync', 'rm', 'rmSync', 'rename', 'renameSync', 'mkdir', 'mkdirSync']) fs[key] = guard.deny;
  for (const key of ['writeFile', 'appendFile', 'unlink', 'rm', 'rename', 'mkdir']) fs.promises[key] = guard.deny;
}
async function main() {
  const emit = process.stdout.write.bind(process.stdout);
  let text = ''; let overflow = false;
  function capture(value) {
    const next = String(value);
    if (text.length + next.length > 65536) overflow = true;
    else text += next;
    return true;
  }
  process.stdout.write = capture; process.stderr.write = capture;
  for (const key of ['log', 'warn', 'error', 'info', 'debug']) console[key] = (...args) => capture(args.filter(v => typeof v === 'string').join(' '));
  let stage = 'ENVIRONMENT'; let guard;
  try {
    assert.equal(process.argv.length, 3); assert.equal(process.argv[2], '--approved-once');
    checkEnvironment(); stage = 'PROVENANCE';
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(LOADER)).digest('hex'), LOADER_SHA);
    for (const [name, version] of [['@google-cloud/functions-framework', '5.0.5'], ['firebase-admin', '14.5.0'], ['firebase-functions', '7.4.0']]) {
      assert.equal(JSON.parse(fs.readFileSync(ROOT + '/node_modules/' + name + '/package.json')).version, version);
    }
    stage = 'GUARDS'; guard = installGuards(); guardProbes(guard); guardFileReads(guard);
    stage = 'LOADER';
    const { getUserFunction } = require(LOADER);
    const loaded = await getUserFunction(ROOT, TARGET, 'http'); // Exactly one loader call; never invoke userFunction.
    assert.ok(loaded && typeof loaded.userFunction === 'function' && loaded.signatureType === 'http');
    assert.equal(guard.count(), 0); assert.equal(overflow, false);
    emit('P8_LOCAL_STARTUP_LOADER_PASS|TARGET=REVOKE|LOADER=1|HANDLER=0|IO=0\n');
  } catch {
    const reason = guard?.count() ? 'IO_DENIED' : category(text);
    emit(`P8_LOCAL_STARTUP_LOADER_STOP|${stage}|${reason}\n`); process.exitCode = 1;
  }
}
if (require.main === module) {
  if (process.argv.length === 3 && process.argv[2] === '--guard-selftest') {
    const guard = installGuards(); guardProbes(guard);
    assert.equal(category('secret UID token pathname'), 'UNCLASSIFIED');
    assert.equal(category('Cannot find module private/path'), 'MODULE_LOAD');
    assert.equal(category('SyntaxError: sensitive'), 'SYNTAX');
    assert.equal(category('P8_LOCAL_IO_DENIED sensitive'), 'IO_DENIED');
    process.stdout.write('P8_LOCAL_STARTUP_GUARD_SELFTEST_PASS\n');
  } else main();
}
