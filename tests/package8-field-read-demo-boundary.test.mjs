import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const matrix = new URL('security-emulator/package8-field-read-transactions.emulator.test.mjs',import.meta.url);
const source = fs.readFileSync(matrix,'utf8');

test('demo preparation pins every actual read-binding dependency and exact Firestore-only loopback config', () => {
  const config = JSON.parse(fs.readFileSync(new URL('../firebase.package8.field-read-emulator.json',import.meta.url),'utf8'));
  assert.deepEqual(config,{firestore:{rules:'firestore.rules'},emulators:{firestore:{host:'127.0.0.1',port:8095},
    hub:{host:'127.0.0.1',port:4415},ui:{enabled:false},singleProjectMode:true}});
  const pins = [...source.matchAll(/'([a-z0-9-]+\.(?:js|json))':'([a-f0-9]{64})'/g)];
  assert.equal(pins.length,12);
  for (const [,name,hash] of pins) assert.equal(createHash('sha256').update(
    fs.readFileSync(new URL('../functions/'+name,import.meta.url))).digest('hex'),hash);
  assert.ok(source.indexOf('P8_FIELD_READ_DEMO_GUARD_DENIED') < source.indexOf("sdkRequire('firebase-admin/app')"));
  assert.match(source,/demo-pal-package8-field-read-transactions/);
  assert.match(source,/createLinkedFieldProductionReadBinding\(\{ db/);
  assert.doesNotMatch(source,/snapshotAuth:\s*\(\)\s*=>|snapshotEmployee:\s*\(\)\s*=>/);
  assert.match(source,/authSnapshotHash:snapshotLinkedFieldAuth\(auth\)/);
  assert.match(source,/employeeSnapshotHash:snapshotLinkedFieldEmployee\(employee\)/);
  assert.doesNotMatch(source,/collectionGroup|recursiveDelete|deleteAll|clearFirestore|applicationDefault|credential:|getAuth\(|https:\/\//);
});

test('wrong host or project denies in real Node before SDK import or initialization', () => {
  for (const patch of [{FIRESTORE_EMULATOR_HOST:'127.0.0.1:8080',GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions'},
    {FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',GCLOUD_PROJECT:'pal-safety-hub-staging'},
    {FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions',GOOGLE_CLOUD_PROJECT:'pal-safety-hub'}]) {
    // Do not inherit the parent test runner's private IPC/test context.
    const env = {...process.env,...patch}; delete env.NODE_TEST_CONTEXT;
    const child = spawnSync(process.execPath,['--test',fileURLToPath(matrix)],
      {env,encoding:'utf8',timeout:10000});
    assert.equal(child.error,undefined); assert.equal(child.status,1);
    assert.match(child.stdout+child.stderr,/P8_FIELD_READ_DEMO_GUARD_DENIED/);
    assert.doesNotMatch(child.stdout+child.stderr,/Cannot find module|MODULE_NOT_FOUND|P8_FIELD_READ_MATRIX_PASS/);
  }
});

test('manifest cleanup is owned-only and real retry evidence is explicitly bounded and qualified', () => {
  assert.match(source,/for \(const path of owned\) await db\.doc\(path\)\.delete\(\)/);
  assert.match(source,/batch\.create\(db\.doc\(path\),row\)/);
  assert.match(source,/await batch\.commit\(\);\s+for \(const path of seed\.keys\(\)\) owned\.add\(path\)/);
  assert.match(source,/maxAttempts:3/g); assert.match(source,/assert\.equal\(attempts,2\)/);
  assert.match(source,/NOT a natural predicate phantom\/conflict or live Auth race/);
  assert.match(source,/P8_FIELD_READ_MATRIX_PASS/); assert.match(source,/P8_FIELD_READ_FIXTURE_CLEANUP_PASS/);
  assert.doesNotMatch(source,/fieldForms\/|employeeIdentityOperations\/|employeeIdentityAudit\//);
});
