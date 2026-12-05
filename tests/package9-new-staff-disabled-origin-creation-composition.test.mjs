import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createNewStaffReservationFirestoreAdapter}=require(
  '../functions-account-admin/new-staff-reservation-firestore-adapter.js');
const {createNewStaffCreationFenceFirestoreStore}=require(
  '../functions-account-admin/new-staff-creation-fence-firestore-store.js');
const {createNewStaffCreationFenceTransactionAdapter}=require(
  '../functions-account-admin/new-staff-creation-fence-transaction-adapter.js');
const {createNewStaffDisabledOriginFinalizationFirestoreStore}=require(
  '../functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js');
const {createNewStaffDisabledOriginFinalizationTransactionAdapter}=require(
  '../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js');
const {createNewStaffDisabledOriginCreationCoordinator}=require(
  '../functions-account-admin/new-staff-disabled-origin-creation-coordinator.js');
const {createNewStaffCreateReceiptFirestoreStore}=require(
  '../functions-account-admin/new-staff-create-receipt-firestore-store.js');
const {createNewStaffCreateReceiptTransactionAdapter}=require(
  '../functions-account-admin/new-staff-create-receipt-transaction-adapter.js');
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.responseLoss=false;}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path,
    get:async()=>this.snapshot(path)};}};}
  snapshot(path){const value=this.docs.get(path);return {exists:value!==undefined,
    data:()=>clone(value)};}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async runTransaction(callback){
    for(let attempt=0;attempt<5;attempt++){
    const reads=new Map(),writes=[];const tx={get:async ref=>{
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        return this.snapshot(ref.path);},
      create:(ref,value)=>writes.push(['create',ref.path,clone(value)]),
      update:(ref,value)=>writes.push(['update',ref.path,clone(value)]),
      set:(ref,value)=>writes.push(['set',ref.path,clone(value)]),
      delete:ref=>writes.push(['delete',ref.path,null])};
    const result=await callback(tx);
    await new Promise(resolve=>setImmediate(resolve));
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    for(const [kind,path] of writes){
      if(kind==='create'&&this.docs.has(path))throw Error('already exists');
      if(kind==='update'&&!this.docs.has(path))throw Error('missing update');
    }
    for(const [kind,path,value] of writes){if(kind==='delete')this.docs.delete(path);
      else this.put(path,value);}
    if(this.responseLoss){this.responseLoss=false;throw Error('response lost');}
    return result;
    }throw Error('transaction conflict');}
}

function composition({createMode='ok',currentMode='ok',issuerDrift=false,
  finalizationLoss=false}={}){
  const NOW=1_800_000_000,key=Buffer.alloc(32,0x37),firestore=new FakeFirestore();
  const fingerprint=crypto.createHash('sha256')
    .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0').update(key).digest('hex');
  firestore.put('staffSetupConfig/emailClaimHmacV1',{
    schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',keyFingerprint:fingerprint,status:'active'});
  firestore.put('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reservation=createNewStaffReservationFirestoreAdapter({firestore,emailHmacKey:key,
    nowSeconds:()=>NOW});
  let issuerReads=0;
  const fence=createNewStaffCreationFenceTransactionAdapter({
    db:createNewStaffCreationFenceFirestoreStore({firestore}),getIssuerAuth:async()=>{
      issuerReads++;return {uid:'admin-1',email:'admin@example.com',
        disabled:issuerDrift&&issuerReads>1,emailVerified:true};},nowSeconds:()=>NOW});
  const finalizer=createNewStaffDisabledOriginFinalizationTransactionAdapter({
    db:createNewStaffDisabledOriginFinalizationFirestoreStore({firestore}),
    emailHmacKey:key,nowSeconds:()=>NOW});
  const receiptAuthority=createNewStaffCreateReceiptTransactionAdapter({
    db:createNewStaffCreateReceiptFirestoreStore({firestore}),nowSeconds:()=>NOW});
  let createCalls=0,currentReads=0,current=null,lossArmed=finalizationLoss;
  let liveCurrentMode=currentMode;
  const authProvider={createDisabled:async request=>{createCalls++;
      current={uid:request.uid,email:request.email,createdAt:NOW*1000,disabled:true,
        emailVerified:false,enrolledFactors:[]};
      if(createMode!=='ok')throw Error(createMode);return {uid:current.uid,email:current.email,
        createdAt:current.createdAt,disabled:true};},getCurrent:async()=>{currentReads++;
      if(liveCurrentMode==='fail')throw Error('current failed');
      const value=clone(current);if(liveCurrentMode==='drift')value.disabled=false;
      if(lossArmed){lossArmed=false;firestore.responseLoss=true;}return value;}};
  const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
    authProvider,receiptAuthority,finalizer});
  const input={issuer,issuerCurrent,targetEmail:'new@example.com',intendedRole:'office',
    idempotencyKey:'request_123456789'};
  return {coordinator,input,firestore,reservation,fence,authProvider,receiptAuthority,finalizer,
    setCurrentMode:value=>{liveCurrentMode=value;},get createCalls(){return createCalls;},
    get currentReads(){return currentReads;}};
}

test('actual adapters and stores compose through one fake disabled provider',async()=>{
  const NOW=1_800_000_000,key=Buffer.alloc(32,0x37),firestore=new FakeFirestore();
  const fingerprint=crypto.createHash('sha256')
    .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0').update(key).digest('hex');
  firestore.put('staffSetupConfig/emailClaimHmacV1',{
    schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',keyFingerprint:fingerprint,status:'active'});
  firestore.put('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reservation=createNewStaffReservationFirestoreAdapter({firestore,emailHmacKey:key,
    nowSeconds:()=>NOW});
  const fenceStore=createNewStaffCreationFenceFirestoreStore({firestore});
  const fence=createNewStaffCreationFenceTransactionAdapter({db:fenceStore,
    getIssuerAuth:async()=>({uid:'admin-1',email:'admin@example.com',disabled:false,
      emailVerified:true}),nowSeconds:()=>NOW});
  const finalStore=createNewStaffDisabledOriginFinalizationFirestoreStore({firestore});
  const finalizer=createNewStaffDisabledOriginFinalizationTransactionAdapter({db:finalStore,
    emailHmacKey:key,nowSeconds:()=>NOW});
  const receiptAuthority=createNewStaffCreateReceiptTransactionAdapter({
    db:createNewStaffCreateReceiptFirestoreStore({firestore}),nowSeconds:()=>NOW});
  let createCalls=0,current=null;
  const authProvider={createDisabled:async request=>{createCalls++;
      assert.equal(request.disabled,true);current={uid:request.uid,email:request.email,
        createdAt:NOW*1000,disabled:true,emailVerified:false,enrolledFactors:[]};
      return {uid:current.uid,email:current.email,createdAt:current.createdAt,disabled:true};},
    getCurrent:async()=>clone(current)};
  const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
    authProvider,receiptAuthority,finalizer});
  const result=await coordinator.execute({issuer,issuerCurrent,targetEmail:'new@example.com',
    intendedRole:'office',idempotencyKey:'request_123456789'});
  assert.equal(result.decision,'CONFIRM_DISABLED_ORIGIN');assert.equal(createCalls,1);
  const operation=firestore.value(`staffSetupProvenance/${result.operationId}`);
  assert.equal(operation.status,'disabled-origin-confirmed');assert.equal(operation.version,3);
  const receipt=firestore.value(`staffSetupCreateReceipts/${result.operationId}`);
  assert.equal(receipt.source,'acknowledged-createUser-result');
  assert.match(receipt.receiptHash,/^[a-f0-9]{64}$/);
  assert.equal(firestore.value(`staffSetupAudit/${result.operationId}_3`).transition,
    'CONFIRM_DISABLED_ORIGIN');
  assert.deepEqual(firestore.value(`users/${result.targetUid}`),{
    schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:result.targetUid,
    email:'new@example.com',role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:result.operationId,authCreatedAt:NOW*1000,createdAt:NOW});
});

test('actual composition concurrent same-key calls create once under transaction conflicts',async()=>{
  const f=composition();const values=await Promise.all([
    f.coordinator.execute(f.input),f.coordinator.execute(f.input)]);
  assert.equal(f.createCalls,1);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY']);
});

test('actual composition ambiguous create and collision leave fenced operation without retry',async()=>{
  for(const mode of ['response-lost','already-exists']){const f=composition({createMode:mode});
    await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
    await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
    assert.equal(f.createCalls,1);
    const operation=[...f.firestore.docs.entries()].find(([path])=>
      path.startsWith('staffSetupProvenance/'))[1];
    assert.equal(operation.status,'auth-create-fenced');assert.equal(operation.version,2);}
});

test('actual composition current read failure or drift leaves fenced operation',async()=>{
  for(const mode of ['fail','drift']){const f=composition({currentMode:mode});
    await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
    assert.equal(f.createCalls,1);assert.equal(f.currentReads,1);
    const operation=[...f.firestore.docs.entries()].find(([path])=>
      path.startsWith('staffSetupProvenance/'))[1];
    assert.equal(operation.status,'auth-create-fenced');}
});

test('actual composition retries only finalization after committed response loss',async()=>{
  const f=composition({finalizationLoss:true});
  await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
  const replay=await f.coordinator.execute(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');assert.equal(f.createCalls,1);
  assert.equal(f.currentReads,2);
});

test('new coordinator process recovers persisted receipt without another create',async()=>{
  const f=composition({currentMode:'fail'});
  await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
  assert.equal(f.createCalls,1);
  assert.ok([...f.firestore.docs.keys()].some(path=>path.startsWith(
    'staffSetupCreateReceipts/')));
  f.setCurrentMode('ok');
  const restarted=createNewStaffDisabledOriginCreationCoordinator({reservation:f.reservation,
    fence:f.fence,authProvider:f.authProvider,receiptAuthority:f.receiptAuthority,
    finalizer:f.finalizer});
  const recovered=await restarted.execute(f.input);
  assert.equal(recovered.decision,'CONFIRM_DISABLED_ORIGIN');
  assert.equal(f.createCalls,1);
});

test('actual composition issuer drift denies before provider',async()=>{
  const f=composition({issuerDrift:true});
  await assert.rejects(f.coordinator.execute(f.input),{code:'permission-denied'});
  assert.equal(f.createCalls,0);assert.equal(f.currentReads,0);
});
