import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {createOwnedReservationConfig,createReservationFixtureBoundary,finalizeReservationSuite}
  from './security-emulator/package9-reservation-fixture-safety.mjs';
const require=createRequire(import.meta.url);
const {createNewStaffReservationFirestoreAdapter}=require(
  '../functions-account-admin/new-staff-reservation-firestore-adapter.js');
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const pins={
  'firebase.package9.reservation-emulator.json':'c45a53ce3a9ece878497054a43e94b885ba21a705f356d0c505e038bf0fb1869',
  'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-reservation.emulator.test.mjs':'7a1a7deece8435bf35b08ff46c05b39dbd284d9a975765bc8477e9f72d73ead3',
  'tests/security-emulator/package9-reservation-fixture-safety.mjs':'6690c68e2014e7d54a2585dcd0b1815a521b003efd68e17e73ce76a3d32773da',
  'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'tools/package9-reservation-phase-classifier.js':'71e148e374d7078f5367e56dae68724be5a8bc5bba6817b778516e6830f0d04c',
  'tests/package9-reservation-classifier.test.cjs':'6ac7521d20909526378d9f7f46ecedf31ff2f78f80bd73f8b56bee490d405483',
  'functions-account-admin/new-staff-reservation-firestore-adapter.js':'645f2c5660c8a06f74dea1471d773bfc62e1f76a91c0a43ec288261f25b41b2a',
  'functions-account-admin/new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76'
};

class FakeFirestore{
  constructor(){this.docs=new Map();}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path,
    get:async()=>this.snapshot(path)};}};}
  snapshot(path){const value=this.docs.get(path);return {exists:value!==undefined,
    data:()=>structuredClone(value)};}
  async runTransaction(callback){const writes=[];const tx={
    get:ref=>Promise.resolve(this.snapshot(ref.path)),
    create:(ref,value)=>writes.push(['create',ref.path,structuredClone(value)]),
    delete:ref=>writes.push(['delete',ref.path])};
    const result=await callback(tx);
    for(const [action,path] of writes)if(action==='create'&&this.docs.has(path)
      ||action==='delete'&&!this.docs.has(path))throw Error('precondition');
    for(const [action,path,value] of writes)action==='create'
      ?this.docs.set(path,value):this.docs.delete(path);
    return result;}
}

test('reservation preparation pins exact Firestore-only artifacts',()=>{
  for(const [name,hash] of Object.entries(pins))assert.equal(sha(name),hash,name);
  const config=JSON.parse(read('firebase.package9.reservation-emulator.json'));
  assert.deepEqual(config.emulators.firestore,{host:'127.0.0.1',port:8095});
  assert.deepEqual(config.emulators.hub,{host:'127.0.0.1',port:4415});
  assert.equal(config.emulators.ui.enabled,false);
  for(const service of ['auth','functions','storage'])assert.equal(service in config.emulators,false);
  const source=read('tests/security-emulator/package9-reservation.emulator.test.mjs').toString();
  for(const value of ['demo-pal-package9-reservation','127.0.0.1:8095',
    'createOwnedReservationConfig','allPreflighted','pathFor(\'uid\')','Promise.allSettled',
    "['audit','uid']",'loseResponseOnce','T+301'])assert.ok(source.includes(value),value);
});

test('dynamic random UID path is preflighted before mutation and exactly cleaned',async()=>{
  const db=new FakeFirestore(),key=Buffer.alloc(32,0x47);
  const fingerprint=crypto.createHash('sha256')
    .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0','utf8').update(key).digest('hex');
  const configRef=db.collection('staffSetupConfig').doc('emailClaimHmacV1');
  const cleanupConfig=await createOwnedReservationConfig(db,configRef,{
    schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',keyFingerprint:fingerprint,status:'active'});
  const boundary=createReservationFixtureBoundary(db),adapter=
    createNewStaffReservationFirestoreAdapter({firestore:boundary.firestore,
      emailHmacKey:key,nowSeconds:()=>3_700_200_000});
  const result=await adapter.reserve({issuer:{uid:'admin-fixture',
    email:'admin-fixture@example.test',role:'admin',factorType:'phone',
    factorUid:'phone-fixture',authTime:3_700_199_900},issuerCurrent:{uid:'admin-fixture',
    role:'admin',accessLevel:'admin',accountState:'active',profileDisabled:false,
    authDisabled:false,emailVerified:true},targetEmail:'staff-fixture@example.test',
    intendedRole:'office',idempotencyKey:'request_fixture_123456'});
  assert.equal(result.decision,'CREATE_RESERVATION');assert.ok(boundary.allPreflighted());
  assert.match(boundary.pathFor('uid'),/^staffSetupUidClaims\/staff_[a-f0-9]{48}$/);
  assert.equal(boundary.paths().length,4);
  await boundary.cleanup();await cleanupConfig();assert.equal(db.docs.size,0);
});

test('suite uncertainty suppresses config cleanup while settled finalization cleans',async()=>{
  let cleaned=0,closed=0;
  await finalizeReservationSuite({uncertain:true,cleanupConfig:async()=>{cleaned++;},
    closeApp:async()=>{closed++;}});
  assert.deepEqual({cleaned,closed},{cleaned:0,closed:1});
  await finalizeReservationSuite({uncertain:false,cleanupConfig:async()=>{cleaned++;},
    closeApp:async()=>{closed++;}});
  assert.deepEqual({cleaned,closed},{cleaned:1,closed:2});
  await assert.rejects(finalizeReservationSuite({uncertain:false,
    cleanupConfig:async()=>{cleaned++;throw Error('cleanup failure');},
    closeApp:async()=>{closed++;}}),/cleanup failure/);
  assert.deepEqual({cleaned,closed},{cleaned:2,closed:3});
});
