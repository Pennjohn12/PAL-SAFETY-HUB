import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const {createNewStaffCreateReceiptFirestoreStore}=require(
  '../functions-account-admin/new-staff-create-receipt-firestore-store.js');
const {createNewStaffCreateReceiptTransactionAdapter}=require(
  '../functions-account-admin/new-staff-create-receipt-transaction-adapter.js');
const clone=value=>value===undefined?undefined:structuredClone(value);
const NOW=1_800_000_000,denial={code:'permission-denied'};

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.responseLoss=false;}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path};}};}
  snapshot(path){const value=this.docs.get(path);return {exists:value!==undefined,
    data:()=>clone(value)};}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  async runTransaction(callback){for(let attempt=0;attempt<5;attempt++){
    const reads=new Map(),writes=[];const tx={get:async ref=>{
      if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
      return this.snapshot(ref.path);},create:(ref,value)=>writes.push([ref.path,clone(value)])};
    const result=await callback(tx);await new Promise(resolve=>setImmediate(resolve));
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    for(const [path] of writes)if(this.docs.has(path))throw Error('already exists');
    for(const [path,value] of writes)this.put(path,value);
    if(this.responseLoss){this.responseLoss=false;throw Error('response lost');}
    return result;}throw Error('conflict');}
}

function fixture(){
  const firestore=new FakeFirestore();
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60,ageSeconds:60};
  const current={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reservation=provenance.reserveCreation({issuer,issuerCurrent:current,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const fenced=provenance.fenceCreation({reservation,issuer,issuerCurrent:current,now:NOW});
  firestore.put(`staffSetupProvenance/${fenced.operationId}`,fenced.nextRecord);
  firestore.put(`staffSetupAudit/${fenced.operationId}_2`,fenced.event);
  const authority=createNewStaffCreateReceiptTransactionAdapter({
    db:createNewStaffCreateReceiptFirestoreStore({firestore}),nowSeconds:()=>NOW});
  const acknowledgement={uid:fenced.nextRecord.targetUid,email:fenced.nextRecord.targetEmail,
    createdAt:NOW*1000,disabled:true};
  return {firestore,authority,operationId:fenced.operationId,record:fenced.nextRecord,
    audit:fenced.event,acknowledgement};
}

test('direct acknowledgement creates one deterministic minimized receipt',async()=>{
  const f=fixture();const value=await f.authority.persistDirectAcknowledgement({
    operationId:f.operationId,providerAcknowledgement:f.acknowledgement});
  assert.equal(value.decision,'PERSIST_CREATE_RECEIPT');
  assert.match(value.receiptHash,/^[a-f0-9]{64}$/);
  assert.deepEqual(setupPolicy.snapshotCreateReceipt(value.createReceipt),value.createReceipt);
  const stored=f.firestore.docs.get(`staffSetupCreateReceipts/${f.operationId}`);
  assert.deepEqual(Object.keys(stored).sort(),['schemaVersion','receiptId','operationId',
    'targetUid','targetEmail','authCreatedAt','source','fenceEventId','receiptHash',
    'recordedAt'].sort());
  assert.equal(JSON.stringify(stored).includes('password'),false);
  assert.equal(JSON.stringify(stored).includes('token'),false);
});

test('exact replay observes the same receipt and never rewrites it',async()=>{
  const f=fixture(),first=await f.authority.persistDirectAcknowledgement({
    operationId:f.operationId,providerAcknowledgement:f.acknowledgement});
  const before=clone(f.firestore.docs.get(`staffSetupCreateReceipts/${f.operationId}`));
  const replay=await f.authority.persistDirectAcknowledgement({operationId:f.operationId,
    providerAcknowledgement:f.acknowledgement});
  assert.equal(replay.decision,'OBSERVE_ONLY');assert.equal(replay.receiptHash,first.receiptHash);
  assert.deepEqual(f.firestore.docs.get(`staffSetupCreateReceipts/${f.operationId}`),before);
});

test('concurrent same acknowledgement has one creator and one observer',async()=>{
  const f=fixture();const request={operationId:f.operationId,
    providerAcknowledgement:f.acknowledgement};
  const values=await Promise.all([f.authority.persistDirectAcknowledgement(request),
    f.authority.persistDirectAcknowledgement(request)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['OBSERVE_ONLY','PERSIST_CREATE_RECEIPT']);
});

test('committed response loss recovers only by exact durable observation',async()=>{
  const f=fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.authority.persistDirectAcknowledgement({operationId:f.operationId,
    providerAcknowledgement:f.acknowledgement}),denial);
  const observed=await f.authority.readExact({operationId:f.operationId});
  assert.equal(observed.decision,'OBSERVE_ONLY');
  assert.deepEqual(observed.createReceipt,{source:'acknowledged-createUser-result',
    operationId:f.operationId,uid:f.acknowledgement.uid,email:f.acknowledgement.email,
    authCreatedAt:f.acknowledgement.createdAt});
});

test('wrong acknowledgement or competing receipt denies without a write',async()=>{
  for(const providerAcknowledgement of [
    {...fixture().acknowledgement,uid:`staff_${'f'.repeat(48)}`},
    {...fixture().acknowledgement,email:'other@example.com'},
    {...fixture().acknowledgement,createdAt:NOW*1000+301000},
    {...fixture().acknowledgement,disabled:false},
    {...fixture().acknowledgement,extra:true},
  ]){const f=fixture();await assert.rejects(f.authority.persistDirectAcknowledgement({
      operationId:f.operationId,providerAcknowledgement}),denial);
    assert.equal(f.firestore.docs.has(`staffSetupCreateReceipts/${f.operationId}`),false);}
  const collision=fixture();collision.firestore.put(
    `staffSetupCreateReceipts/${collision.operationId}`,{bad:true});
  await assert.rejects(collision.authority.persistDirectAcknowledgement({
    operationId:collision.operationId,providerAcknowledgement:collision.acknowledgement}),denial);
});

test('absent partial or corrupt receipt denies and is never repaired',async()=>{
  const absent=fixture();await assert.rejects(absent.authority.readExact({
    operationId:absent.operationId}),denial);
  assert.equal(absent.firestore.docs.has(`staffSetupCreateReceipts/${absent.operationId}`),false);
  const corrupt=fixture();corrupt.firestore.put(`staffSetupCreateReceipts/${corrupt.operationId}`,
    {bad:true});
  await assert.rejects(corrupt.authority.readExact({operationId:corrupt.operationId}),denial);
  assert.deepEqual(corrupt.firestore.docs.get(`staffSetupCreateReceipts/${corrupt.operationId}`),
    {bad:true});
});

test('process loss before receipt persistence leaves no recoverable receipt',async()=>{
  const f=fixture();
  // The provider acknowledgement exists only in this test's memory and is deliberately
  // not passed to the authority, modeling loss before the server-owned receipt write.
  await assert.rejects(f.authority.readExact({operationId:f.operationId}),denial);
  assert.equal(f.firestore.docs.has(`staffSetupCreateReceipts/${f.operationId}`),false);
});

test('canonical provenance fields are required before receipt persistence',async()=>{
  const mutations=[
    value=>{value.intendedRole='admin';},
    value=>{value.idempotencyKey='different_request';},
    value=>{value.intentFingerprint='f'.repeat(64);},
    value=>{value.issuerUid='other-admin';},
    value=>{value.invitationId='f'.repeat(64);},
    value=>{value.claimFingerprint='f'.repeat(64);},
    value=>{value.consumedReason='claim';},
  ];
  for(const mutate of mutations){const f=fixture();const path=`staffSetupProvenance/${f.operationId}`;
    const changed=clone(f.firestore.docs.get(path));mutate(changed);f.firestore.put(path,changed);
    await assert.rejects(f.authority.persistDirectAcknowledgement({operationId:f.operationId,
      providerAcknowledgement:f.acknowledgement}),denial);
    assert.equal(f.firestore.docs.has(`staffSetupCreateReceipts/${f.operationId}`),false);}
});

test('confirmed operation exact-read binds canonical creation time and provenance receipt hash',
  async()=>{
    const valid=fixture();const persisted=await valid.authority.persistDirectAcknowledgement({
      operationId:valid.operationId,providerAcknowledgement:valid.acknowledgement});
    const operationPath=`staffSetupProvenance/${valid.operationId}`;
    const confirmed=provenance.confirmDisabledCreation({fenced:valid.record,
      createReceipt:persisted.createReceipt,currentAuth:{uid:valid.acknowledgement.uid,
        email:valid.acknowledgement.email,createdAt:valid.acknowledgement.createdAt,
        disabled:true,emailVerified:false,enrolledFactors:[]},now:NOW}).nextRecord;
    valid.firestore.put(operationPath,confirmed);
    assert.equal((await valid.authority.readExact({operationId:valid.operationId})).decision,
      'OBSERVE_ONLY');

    for(const mutate of [
      value=>{value.authCreatedAt+=1000;},
      value=>{value.receiptHash='f'.repeat(64);},
    ]){const f=fixture();const saved=await f.authority.persistDirectAcknowledgement({
        operationId:f.operationId,providerAcknowledgement:f.acknowledgement});
      const value=clone(provenance.confirmDisabledCreation({fenced:f.record,
        createReceipt:saved.createReceipt,currentAuth:{uid:f.acknowledgement.uid,
          email:f.acknowledgement.email,createdAt:f.acknowledgement.createdAt,
          disabled:true,emailVerified:false,enrolledFactors:[]},now:NOW}).nextRecord);
      mutate(value);f.firestore.put(`staffSetupProvenance/${f.operationId}`,value);
      await assert.rejects(f.authority.readExact({operationId:f.operationId}),denial);}
  });

test('adapter independently rejects out-of-window stored creation time',async()=>{
  const f=fixture();const persisted=await f.authority.persistDirectAcknowledgement({
    operationId:f.operationId,providerAcknowledgement:f.acknowledgement});
  const path=`staffSetupCreateReceipts/${f.operationId}`;
  const value=clone(f.firestore.docs.get(path));value.authCreatedAt=(NOW+301)*1000;
  value.receiptHash=require('node:crypto').createHash('sha256').update(JSON.stringify([
    'P9_NEW_STAFF_CREATE_RECEIPT_V1','receipt',f.operationId,value.targetUid,value.targetEmail,
    value.authCreatedAt,value.fenceEventId])).digest('hex');
  const docs=new Map([[`staffSetupProvenance/${f.operationId}`,clone(f.record)],
    [`staffSetupAudit/${f.operationId}_2`,clone(f.audit)],[path,value]]);
  const direct=createNewStaffCreateReceiptTransactionAdapter({db:{runTransaction:async callback=>
    callback({get:async name=>clone(docs.get(name)),create:()=>assert.fail()})},nowSeconds:()=>NOW});
  assert.equal(persisted.decision,'PERSIST_CREATE_RECEIPT');
  await assert.rejects(direct.readExact({operationId:f.operationId}),denial);
});

test('store refuses alternate paths partial reads and non-create writes',async()=>{
  const f=fixture(),store=createNewStaffCreateReceiptFirestoreStore({firestore:f.firestore});
  await assert.rejects(store.runTransaction(async tx=>{
    await tx.get(`staffSetupAudit/${f.operationId}_2`);}),denial);
  await assert.rejects(store.runTransaction(async tx=>{
    await tx.get(`staffSetupProvenance/${f.operationId}`);
    await tx.get(`staffSetupAudit/${f.operationId}_3`);}),denial);
});

test('receipt boundary is unwired and has no lookup repair provider SDK or endpoint',()=>{
  const sources=['../functions-account-admin/new-staff-create-receipt-transaction-adapter.js',
    '../functions-account-admin/new-staff-create-receipt-firestore-store.js'].map(path=>
    fs.readFileSync(new URL(path,import.meta.url),'utf8')).join('\n');
  for(const forbidden of ['firebase-admin','getUser(', 'getUserByEmail(','listUsers',
    'updateUser(','deleteUser(','onCall(','onRequest(','tx.update','tx.set','tx.delete'])
    assert.equal(sources.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-create-receipt'),false);
});
