'use strict';

const fs = require('node:fs');
const phases = Object.freeze([
  'ENTRY', 'IO_GUARDS', 'SOURCE_PINS', 'DEPENDENCY_PINS', 'FACADE_IMPORT',
  'FACADE_CHECKS', 'ENDPOINT_IMPORT', 'CALLABLE_GUARDS',
  'GUARD_1', 'GUARD_2', 'GUARD_3', 'GUARD_4', 'GUARD_5', 'GUARD_6', 'GUARD_7',
]);
let phaseIndex = 0;
function phase(name) {
  if (name !== phases[phaseIndex]) throw new Error('P8_OFFLINE_PHASE_INVALID');
  fs.writeSync(1, `P8_OFFLINE_PHASE=${name}\n`);
  phaseIndex++;
}
phase('ENTRY');
(async () => {
// Read-only local integration check. Never installs or changes probe dependencies.
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');
const Module = require('node:module');

const root = path.resolve(__dirname, '..');
const sourceRoot = path.join(root, 'functions-employee-link');
const probe = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-current-source-sdk14-probe-8de4d9b/payload/source/functions-employee-link';
const sha = body => crypto.createHash('sha256').update(body).digest('hex');
function deny() { throw new Error('P8_OFFLINE_IO_DENIED'); }
for (const name of ['node:net', 'node:tls', 'node:http', 'node:https', 'node:http2', 'node:dgram', 'node:dns']) {
  const api = require(name);
  for (const key of ['connect', 'createConnection', 'request', 'get', 'resolve', 'lookup', 'createSocket']) {
    if (typeof api[key] === 'function') api[key] = deny;
  }
}
require('node:net').Socket.prototype.connect = deny;
for (const key of ['lookup', 'resolve', 'resolve4', 'resolve6']) require('node:dns').promises[key] = deny;
for (const key of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) require('node:child_process')[key] = deny;
globalThis.fetch = deny;
assert.throws(() => globalThis.fetch('https://example.invalid'), /P8_OFFLINE_IO_DENIED/);
assert.throws(() => require('node:http2').connect('https://example.invalid'), /P8_OFFLINE_IO_DENIED/);
assert.throws(() => new (require('node:net').Socket)().connect(443, 'example.invalid'), /P8_OFFLINE_IO_DENIED/);
assert.throws(() => require('node:dns').promises.lookup('example.invalid'), /P8_OFFLINE_IO_DENIED/);
assert.throws(() => require('node:child_process').spawnSync('unused'), /P8_OFFLINE_IO_DENIED/);
phase('IO_GUARDS');

async function main() {
  assert.equal(process.version, 'v22.23.2');
  assert.equal(process.argv.length, 2);
  phase('SOURCE_PINS');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'output/package8-sdk14-disabled-4cc931d/manifest.json'), 'utf8'));
  assert.equal(manifest.sourceCommit, '4cc931df125011be93f09e66d16739542a3736da');
  assert.equal(manifest.archiveSha256, 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22');
  assert.equal(sha(fs.readFileSync(path.join(root, 'output/package8-sdk14-disabled-4cc931d/source.tgz'))), manifest.archiveSha256);
  assert.equal(manifest.files.length, 18);
  for (const entry of manifest.files) {
    assert.ok(entry.path === 'firebase.employee-link.staging.json' || /^functions-employee-link\/[.A-Za-z0-9_-]+$/.test(entry.path));
    const body = fs.readFileSync(path.join(root, entry.path));
    assert.equal(body.length, entry.bytes);
    assert.equal(sha(body), entry.sha256);
  }
  phase('DEPENDENCY_PINS');
  for (const name of ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml']) {
    assert.deepEqual(fs.readFileSync(path.join(sourceRoot, name)), fs.readFileSync(path.join(probe, name)));
  }
  for (const [name, version] of [['firebase-admin', '14.5.0'], ['firebase-functions', '7.4.0']]) {
    assert.equal(JSON.parse(fs.readFileSync(path.join(probe, 'node_modules', name, 'package.json'), 'utf8')).version, version);
  }
  // Only dedicated source SDK imports are redirected. Other codebases are untouched.
  const sdkRequire = Module.createRequire(path.join(probe, 'package.json'));
  const original = Module._resolveFilename;
  Module._resolveFilename = function(request, parent, ...rest) {
    if (parent?.filename.startsWith(sourceRoot + path.sep) && /^(firebase-admin|firebase-functions)(\/|$)/.test(request)) {
      return sdkRequire.resolve(request);
    }
    return original.call(this, request, parent, ...rest);
  };
  try {
    phase('FACADE_IMPORT');
    const admin = require('../functions-employee-link/firebase-admin-compat.js');
    phase('FACADE_CHECKS');
    assert.ok(Array.isArray(admin.apps));
    assert.equal(typeof admin.initializeApp, 'function');
    assert.equal(typeof admin.firestore, 'function');
    assert.equal(typeof admin.auth, 'function');
    assert.equal(typeof admin.storage, 'function');
    assert.equal(typeof admin.firestore.FieldValue.serverTimestamp, 'function');
    assert.equal(typeof admin.firestore.Timestamp.fromMillis, 'function');
    assert.equal(admin.firestore.Timestamp.fromMillis(1234).toMillis(), 1234);
    assert.ok(admin.firestore.FieldValue.serverTimestamp());
    phase('ENDPOINT_IMPORT');
    const endpoints = require('../functions-employee-link/index.js');
    assert.deepEqual(Object.keys(endpoints).sort(), manifest.callableExports);
    phase('CALLABLE_GUARDS');
    let guards = 0;
    for (const name of manifest.callableExports) {
      await assert.rejects(endpoints[name].run({data: {}}), error => error.code === 'unauthenticated');
      await assert.rejects(endpoints[name].run({auth: {uid: 'synthetic-offline-only'}, data: {}}), error =>
        error.code === 'failed-precondition' && error.message === 'Employee-link state is not eligible.');
      guards++;
      phase(`GUARD_${guards}`);
    }
    assert.equal(guards, 7);
    fs.writeSync(1, 'P8_SDK14_OFFLINE_ARCHIVE_FACADE_AND_SEVEN_GUARDS_PASS\n');
  } finally {
    Module._resolveFilename = original;
  }
}
await main();
})().catch(() => { process.exitCode = 1; try { fs.writeSync(1, 'P8_SDK14_OFFLINE_CHECK_FAIL\n'); } catch {} });
