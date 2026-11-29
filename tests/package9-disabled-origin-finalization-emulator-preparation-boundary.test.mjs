import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const pins=Object.freeze({
  'firebase.package9.disabled-origin-finalization-emulator.json':'115e72ac4b83a19b7292d758be42a1943a622b3cba6fc46a96af9dee157ae909',
  'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-disabled-origin-finalization.emulator.test.mjs':'0ef189371877b171019446308de5a41d34db43d4d489d0c79b4d16245c3946bc',
  'tests/security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs':'60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f',
  'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'tools/package9-disabled-origin-finalization-phase-classifier.js':'dbe48da71e508088d9379db6ae8041a33e34cc023ed90f5698b6dc910ee2e9c5',
  'functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
  'functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js':'1581b1cd40fd542a1005d7882a4df968ada9584d0e417c003f7ddda9566271ee',
  'functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js':'3c989b1569bed52717774754fde9aea107d5090a257ffde07800d3c6eebd313a'});

test('finalization preparation pins exact Firestore-only artifacts',()=>{
  for(const [name,hash] of Object.entries(pins))assert.equal(sha(name),hash,name);
  const config=JSON.parse(read('firebase.package9.disabled-origin-finalization-emulator.json'));
  assert.deepEqual(config,{firestore:{rules:'firestore.package9.factor-demo.rules'},
    emulators:{firestore:{host:'127.0.0.1',port:8096},hub:{host:'127.0.0.1',port:4416},
      ui:{enabled:false},singleProjectMode:true}});
});

test('matrix is one synthetic receipt/Auth row with exact ownership cleanup',()=>{
  const source=read('tests/security-emulator/package9-disabled-origin-finalization.emulator.test.mjs')
    .toString();
  for(const value of ['demo-pal-package9-disabled-origin-finalization','127.0.0.1:8096',
    'PAL_PACKAGE9_DISABLED_ORIGIN_FINALIZATION_MATRIX_COMPLETE','createFixtureSafety',
    'createTransactionBoundary','acknowledged-createUser-result','disabled:true',
    'emailVerified:false','enrolledFactors:[]','await app.delete()'])assert.ok(source.includes(value),value);
  for(const forbidden of ['createUser(', 'getUser(', 'getUserByEmail(', 'updateUser(',
    'deleteUser(', 'sendEmail', 'sendSms', 'onCall(', 'onRequest('])
    assert.equal(source.includes(forbidden),false,forbidden);
});

test('matrix distinguishes deliberate restart from SDK retry and remains locally skipped',()=>{
  const source=read('tests/security-emulator/package9-disabled-origin-finalization.emulator.test.mjs')
    .toString();
  assert.match(source,/deliberately aborts and restarts one real transaction/);
  assert.match(source,/not a claim about automatic SDK callback retry behavior/);
  assert.match(source,/skip:!inheritedHost/);
  assert.match(source,/Promise\.all\(operations\.map\(observeStarted\)\)/);
  assert.match(source,/runOwnedFinalizationFixture/);
  assert.match(source,/console\.log\('PAL_PACKAGE9_DISABLED_ORIGIN_FINALIZATION_MATRIX_COMPLETE'\)/);
  assert.doesNotMatch(source,/console\.log\('# PAL_PACKAGE9/);
});
