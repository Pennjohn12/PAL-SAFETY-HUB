import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const read = name => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const sha = name => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${name}`, import.meta.url))).digest('hex');
const matrix = 'tests/security-emulator/package8-sdk14-transactions.emulator.test.mjs';

test('SDK14 matrix uses one demo/loopback Firestore tuple and exact dedicated code', () => {
  const source = read(matrix);
  const config = JSON.parse(read('firebase.package8.sdk14-emulator.json'));
  assert.deepEqual(Object.keys(config).sort(), ['emulators', 'firestore']);
  assert.deepEqual(config.emulators, {firestore: {host: '127.0.0.1', port: 8094}, hub: {host: '127.0.0.1', port: 4414}, ui: {enabled: false}, singleProjectMode: true});
  assert.match(source, /demo-pal-package8-sdk14-transactions/);
  assert.match(source, /reviewedHost = '127\.0\.0\.1:8094'/);
  assert.ok(source.indexOf('P8_SDK14_EMULATOR_HOST_DENIED') < source.indexOf("sdkRequire('firebase-admin/app')"));
  assert.match(source, /firebase-admin\/package\.json.*version, '14\.5\.0'/);
  assert.match(source, /const db = getFirestore\(app\)/);
  assert.doesNotMatch(source, /functions\/node_modules|app\.firestore\(|getUser\(|listUsers|createUser|gcloud|https:\/\//);
  for (const file of ['employee-link-policy.js', 'employee-link-transaction-adapter.js']) {
    assert.ok(source.includes(sha(`functions-employee-link/${file}`)));
  }
});

test('fixture actors, deterministic operations, atomicity and cleanup are fail closed', () => {
  const source = read(matrix);
  assert.match(source, /action === 'create-pending' \? ids\.actor : ids\.actor2/);
  assert.match(source, /users\/\$\{ids\.actor2\}.*role: 'admin'/);
  assert.match(source, /operationId\(\[1, 2, 3, 5, 7\]\.includes\(index\) \? ids\.actor2 : ids\.actor, key\)/);
  assert.ok(source.indexOf('assert.ok(before.every') < source.indexOf('ownsDemoPaths = true'));
  assert.match(source, /if \(ownsDemoPaths\) \{\s+await removeKnown/);
  assert.match(source, /finally \{\s+await deleteApp\(app\)/);
  for (const marker of ['Promise.allSettled', 'FINAL_EVIDENCE_MISMATCH', 'collision: true', 'RESUME_EXACT_PENDING', 'CREATE_REQUIRES_ABSENT_IDENTITY_PAIR', 'approvedAudit', 'operationLock', 'after.every']) {
    assert.ok(source.includes(marker), marker);
  }
});

test('wrong endpoint fails before SDK initialization without connecting', () => {
  const result = spawnSync(process.execPath, [fileURLToPath(new URL(`../${matrix}`, import.meta.url))], {
    encoding: 'utf8', timeout: 5000, windowsHide: true,
    env: {SystemRoot: process.env.SystemRoot, FIRESTORE_EMULATOR_HOST: '127.0.0.1:8086'}
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /P8_SDK14_EMULATOR_HOST_DENIED/);
});
