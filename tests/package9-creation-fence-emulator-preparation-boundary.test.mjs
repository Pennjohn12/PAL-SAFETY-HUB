import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {settleStarted} from './security-emulator/package9-new-staff-mfa-preparation-guards.mjs';
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const expected=Object.freeze({
  'firebase.package9.creation-fence-emulator.json':'c639716afaa2c8974bb823877c829277434e8441b41fbb8b732130a45367d9cd',
  'tests/security-emulator/package9-creation-fence.emulator.test.mjs':'487283c2572829380eb5546d98af5fec378ffd0f37cb246cdfa86322348e560c',
  'tools/package9-creation-fence-phase-classifier.js':'6da042bd1d2d8c2601c429cc4c991afe561330ccc5849723deafbfa75580cf9b',
  'tests/package9-creation-fence-classifier.test.cjs':'998e11b2ffae7f6dfbeaad0436a0401536ebfc57d716bfefd720d1ca7e7d33a4',
  'functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
  'functions-account-admin/new-staff-creation-fence-transaction-adapter.js':'0fcd76c85e99177ee5c27caf83647e5059ed8099bd261edaefb62aabc1802264',
  'functions-account-admin/new-staff-creation-fence-firestore-store.js':'506b5bb57483bd2dc7ed82da09f8de3dacaead23fe93e7f64e800bd612c5ed69',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d'
});
test('creation-fence demo pins the exact local Firestore-only boundary',()=>{
  for(const [name,hash] of Object.entries(expected))assert.equal(sha(name),hash,name);
  const config=JSON.parse(read('firebase.package9.creation-fence-emulator.json'));
  assert.deepEqual(Object.keys(config.emulators).sort(),['firestore','hub','singleProjectMode','ui']);
  assert.equal(config.emulators.firestore.host,'127.0.0.1');
  assert.equal(config.emulators.firestore.port,8094);
  assert.equal(config.emulators.hub.port,4414);
  assert.equal(config.emulators.ui.enabled,false);
  assert.equal(config.emulators.auth,undefined);
});
test('matrix remains synthetic Auth, exact project and one fixed marker',()=>{
  const source=read('tests/security-emulator/package9-creation-fence.emulator.test.mjs').toString();
  assert.match(source,/demo-pal-package9-creation-fence/);
  assert.match(source,/127\.0\.0\.1:8094/);
  assert.equal((source.match(/PAL_PACKAGE9_CREATION_FENCE_MATRIX_COMPLETE/g)||[]).length,1);
  assert.doesNotMatch(source,/auth\(\)|createUser|generatePasswordResetLink|sendPasswordResetEmail/);
  for(const label of ['race','response','retry','collision','drift'])assert.ok(source.includes(`'${label}'`));
  assert.match(source,/settleStarted\(adapters\.map/);
  assert.doesNotMatch(source,/const results=await Promise\.all\(/);
});
test('reviewed drain helper settles a late sibling before surfacing early failure',async()=>{
  let lateSettled=false;
  await assert.rejects(settleStarted([Promise.reject(Error('early')),
    new Promise(resolve=>setTimeout(()=>{lateSettled=true;resolve('late');},10))],1000),/early/);
  assert.equal(lateSettled,true);
  await assert.rejects(settleStarted([new Promise(()=>{})],2),
    error=>error?.uncertain===true);
});
