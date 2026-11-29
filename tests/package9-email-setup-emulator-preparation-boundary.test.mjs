import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {settleStarted} from './security-emulator/package9-new-staff-mfa-preparation-guards.mjs';
const read=name=>fs.readFileSync(new URL(`../${name}`,import.meta.url));
const sha=name=>crypto.createHash('sha256').update(read(name)).digest('hex');
const pins=Object.freeze({
  'firebase.package9.email-setup-emulator.json':'9c512a71f171ec46e3c6d2a2114aba78f45522cda9b745e42414e4c84a2ebb9d',
  'firestore.package9.factor-demo.rules':'7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-email-setup.emulator.test.mjs':'8c89ddca2799b107892d0678283e466b0d2707305eace146d380c4bf4cdab2ed',
  'tests/security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs':'60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f',
  'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'tools/package9-email-setup-phase-classifier.js':'04fee3e4ce890777b64892faa9fd5c820a62f11acdeed4b3643c62643ed54372',
  'functions-account-admin/new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76',
  'functions-account-admin/new-staff-email-setup-activation-policy.js':'53a21675dc5140ad5f00622b4ead038cf485edd3b08959a4c5dd7d82653c6ed8',
  'functions-account-admin/new-staff-email-setup-transaction-adapter.js':'874ba57e15ecdaf4fc198ac081b99d1ffe10326ad0f1ef6521212899e6fe5105',
  'functions-account-admin/new-staff-email-setup-firestore-store.js':'59bee45a271b1dddd8dd5cd1936b26cf11bea1e85a5254012c5f78a339a07a75',
  'functions-account-admin/new-staff-email-setup-activation-outcome-policy.js':'e142f2802095cff0dfe590c64c9b545f91a927490cdbf12dba5287e8906a2d1e',
  'functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js':'6ca574cd5a0516bf2022ad3d90038fd2eee0dda6ce6ae163fbdd96308d629521',
  'functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js':'0709b6dd688de35e7d94f0cffc8df544d466a532ddd9d04ffbb29849516db641',
  'functions-account-admin/new-staff-create-receipt-transaction-adapter.js':'d80ad8e98ad89ed75956cd0a63265834517c61987121f7b6d9f5ed79bae72bfc',
  'functions-account-admin/new-staff-create-receipt-firestore-store.js':'467ef89cec0d291062cc6338cb5a4fa0cd22ce9a2ff90265036077330d69c05e',
  'functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js':'38d252836a69fb2020a8b42fbbe3464fd67da5314d6ab30a0098e66c8b0ae718',
  'functions-account-admin/new-staff-email-setup-invitation-possession-policy.js':'01fcee52583a9542d269be4aef8c5f1412e43afa6fac99f6cd0918b12606880b',
  'functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js':'c5383e35e5ed0720047cebf2881e1c434c43cb4874a69f788f221f7b52a4e0a0',
  'functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js':'9b81f8e296baf3a3f89cf9da7fced2137e05865b6875eb639a5a6413b3f58085'});

test('email setup preparation pins exact Firestore-only artifacts',()=>{
  for(const [name,hash] of Object.entries(pins))assert.equal(sha(name),hash,name);
  const config=JSON.parse(read('firebase.package9.email-setup-emulator.json'));
  assert.deepEqual(config,{firestore:{rules:'firestore.package9.factor-demo.rules'},
    emulators:{firestore:{host:'127.0.0.1',port:8098},hub:{host:'127.0.0.1',port:4418},
      ui:{enabled:false},singleProjectMode:true}});
});

test('outcome and invitation matrix is one deterministic fake-Auth row with exact cleanup',()=>{
  const source=read('tests/security-emulator/package9-email-setup.emulator.test.mjs').toString();
  for(const value of ['demo-pal-package9-email-setup-outcome','127.0.0.1:8098',
    'PAL_PACKAGE9_EMAIL_SETUP_INVITATION_MATRIX_COMPLETE','createFixtureSafety',
    'createTransactionBoundary','runOwnedFinalizationFixture','SECRET_A','SECRET_B',
    'createNewStaffEmailSetupActivationOutcomeTransactionAdapter',
    'createNewStaffEmailSetupActivationOutcomeFirestoreStore',
    'createNewStaffCreateReceiptTransactionAdapter',
    'createNewStaffEmailSetupInvitationIssueCoordinator',
    'createNewStaffEmailSetupInvitationPossessionFirestoreStore','await app.delete()'])
    assert.ok(source.includes(value),value);
  for(const forbidden of ['createUser(', 'getUser(', 'getUserByEmail(', 'updateUser(',
    'deleteUser(', 'generatePasswordResetLink', 'sendEmail', 'sendSms', 'onCall(', 'onRequest('])
    assert.equal(source.includes(forbidden),false,forbidden);
});

test('matrix covers reviewed outcome atomicity denial and replay cases and remains skipped',()=>{
  const source=read('tests/security-emulator/package9-email-setup.emulator.test.mjs').toString();
  for(const value of ['Promise.allSettled','OBSERVE_ONLY','FENCE_ACTIVATION_ATTEMPT',
    'CONFIRM_LIMITED_SETUP_WINDOW','QUARANTINE_ACTIVATION','deleteOwned','replaceOwned',
    'loseResponseOnce','accountState:\'active\'','outcomeAdapter.decide',
    'settleStarted([track(f.outcomeAdapter.decide',
    'skip:!inheritedHost',
    'console.log(\'PAL_PACKAGE9_EMAIL_SETUP_INVITATION_MATRIX_COMPLETE\')'])
    assert.ok(source.includes(value),value);
  assert.doesNotMatch(source,/console\.log\('# PAL_PACKAGE9/);
});

test('matrix consolidates durable receipt issuance and one-use possession cases',()=>{
  const source=read('tests/security-emulator/package9-email-setup.emulator.test.mjs').toString();
  for(const value of ['receiptAuthority','Promise.allSettled([track(issueA.issue',
    'CONFIRM_INVITATION_POSSESSION','wrong-secret','expiryNow=NOW+900','deleteOwned(f.refs.auditA1',
    'possessionAdapter.consume','PAL_PACKAGE9_EMAIL_SETUP_INVITATION_MATRIX_COMPLETE'])
    assert.ok(source.includes(value),value);
  assert.equal(source.includes('PAL_PACKAGE9_EMAIL_SETUP_OUTCOME_MATRIX_COMPLETE'),false);
});

test('the exact shared settle path unwraps success and drains before rejection',async()=>{
  const values=await settleStarted([Promise.resolve({decision:'CONFIRM_LIMITED_SETUP_WINDOW'}),
    Promise.resolve({decision:'OBSERVE_ONLY'})],1000);
  assert.deepEqual(values.map(value=>value.decision),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  let drained=false;
  const rejection=new Promise((resolve,reject)=>setImmediate(()=>{
    drained=true;reject(Error('fixed-rejection-fixture'));}));
  await assert.rejects(settleStarted([Promise.resolve({decision:'OBSERVE_ONLY'}),rejection],
    1000),/fixed-rejection-fixture/);
  assert.equal(drained,true);
});
