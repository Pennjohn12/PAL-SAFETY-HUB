'use strict';
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {createRequire}=require('node:module');
try {
  assert.equal(process.version,'v22.23.2');assert.equal(process.argv.length,2);
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r05';
  const source=path.join(root,'payload/functions-employee-link');
  const sdkRequire=createRequire(path.join(source,'package.json'));
  for (const name of ['firebase-admin/app','firebase-admin/firestore']) {
    const resolved=fs.realpathSync(sdkRequire.resolve(name));
    assert.ok(resolved.startsWith(fs.realpathSync(root)+path.sep));
  }
  assert.equal(JSON.parse(fs.readFileSync(path.join(source,'node_modules/firebase-admin/package.json'))).version,'14.5.0');
  assert.equal(typeof sdkRequire('firebase-admin/app').initializeApp,'function');
  assert.equal(typeof sdkRequire('firebase-admin/firestore').getFirestore,'function');
  assert.equal(typeof sdkRequire('firebase-admin/firestore').Transaction.prototype.get,'function');
  // No initializeApp/getFirestore/Auth operation, emulator or service request.
  process.stdout.write('P8_FIELD_SDK_OFFLINE_IMPORT_PASS\n');
} catch { process.stdout.write('P8_FIELD_SDK_OFFLINE_IMPORT_STOP\n');process.exitCode=1; }
