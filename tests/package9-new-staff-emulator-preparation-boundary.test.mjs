import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {settleStarted,observeStarted,createPreReadGate}
  from './security-emulator/package9-new-staff-mfa-preparation-guards.mjs';

const read=relative=>fs.readFileSync(new URL(`../${relative}`,import.meta.url));
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');

test('new-staff demo config is fixed local deny-all Firestore only',()=>{
  const config=JSON.parse(read('firebase.package9.new-staff-mfa-emulator.json'));
  assert.deepEqual(config,{
    firestore:{rules:'firestore.package9.factor-demo.rules'},
    emulators:{firestore:{host:'127.0.0.1',port:8093},
      hub:{host:'127.0.0.1',port:4413},ui:{enabled:false},singleProjectMode:true}
  });
  assert.match(read('firestore.package9.factor-demo.rules').toString(),
    /allow read, write: if false;/);
});

test('prepared matrix pins reviewed source and fixture-safety bytes',()=>{
  const matrix=read('tests/security-emulator/package9-new-staff-mfa.emulator.test.mjs').toString();
  for(const [name,expected] of Object.entries({
    'new-staff-mfa-completion-firestore-store.js':'552f2f4fb36b1aa027cbc8d9e3da7946e99222f54dd05b246a98c6273fd6fa14',
    'new-staff-mfa-completion-transaction-adapter.js':'ec557e1b1b7b2a6a24afbfebeafe41b6e3e574bb4193546b4f607c2f7cc66232',
    'new-staff-mfa-completion-policy.js':'53c81b9a17a2f51b847d0449650356f2f3399a80feceb4b419126d840ad0bebf',
    'privileged-role-setup-invitation-policy.js':'4f2e2b999454b8aa556fb0d7ad59f8351544220b8ad447efa3d4d1b74843a78a',
    'new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76'
  })){
    assert.equal(sha(read(`functions-account-admin/${name}`)),expected,name);
    assert.ok(matrix.includes(expected),`matrix pins ${name}`);
  }
  const helper='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7';
  assert.equal(sha(read('tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs')),helper);
  assert.ok(matrix.includes(helper));
});

test('environment guards and exact fixture ownership precede any demo Admin initialization',()=>{
  const matrix=read('tests/security-emulator/package9-new-staff-mfa.emulator.test.mjs').toString();
  assert.ok(matrix.includes("const host='127.0.0.1:8093',projectId='demo-pal-package9-new-staff-mfa'"));
  assert.ok(matrix.indexOf('if(inheritedHost&&inheritedHost!==host)')<matrix.indexOf('function loadAdmin()'));
  assert.ok(matrix.indexOf('await safety.preflight()')<matrix.indexOf('await safety.seedCreate('));
  assert.ok(matrix.includes('if(safety.seedCommitted&&!uncertain)await safety.cleanup()'));
  assert.ok(matrix.includes('const results=await settleStarted([first,second],20000)'));
  assert.ok(matrix.includes('x.setBeforeInvitationRead(gate.beforeRead)'));
  assert.ok(matrix.includes('const store=createNewStaffMfaCompletionFirestoreStore({firestore:demoFirestore})'));
  assert.ok(matrix.indexOf('if(documentRef.path===refs.invitation.path&&beforeInvitationRead)')
    <matrix.indexOf('return nativeTx.get(documentRef)'));
  assert.ok(matrix.includes('{skip:!inheritedHost}'));
  assert.ok(matrix.indexOf('const admin=loadAdmin()')>matrix.indexOf('{skip:!inheritedHost}'));
});

test('parallel rejection drains a late operation before caller can clean',async()=>{
  let releaseLate,lateFinished=false,returned=false;
  const late=new Promise(resolve=>{releaseLate=resolve;}).then(()=>{lateFinished=true;});
  const draining=settleStarted([Promise.reject(Error('first failed')),late],1000)
    .finally(()=>{returned=true;});
  await Promise.resolve();
  assert.equal(returned,false);
  releaseLate();
  await assert.rejects(draining,/first failed/);
  assert.equal(lateFinished,true);
  assert.equal(returned,true);
});

test('timeout marks an unsettled operation unsafe for fixture cleanup',async()=>{
  let safeToClean=true;
  try{await settleStarted([Promise.reject(Error('early')),new Promise(()=>{})],20);}
  catch(error){safeToClean=error.uncertain!==true;}
  assert.equal(safeToClean,false);
});

test('staged revocation commits before first read and pending rejection is observed',async()=>{
  const gate=createPreReadGate();
  let value='claimed',readStarted=false;
  const pending=observeStarted((async()=>{
    await gate.beforeRead();
    readStarted=true;
    if(value==='revoked')throw Error('revoked before read');
  })());
  await gate.entered;
  assert.equal(readStarted,false);
  value='revoked';
  gate.release();
  const outcome=await pending;
  assert.equal(outcome.status,'rejected');
  assert.match(outcome.reason.message,/revoked before read/);
});
