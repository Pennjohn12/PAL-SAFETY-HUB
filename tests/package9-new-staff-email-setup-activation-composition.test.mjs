import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const outcomePolicy=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js');
const {createNewStaffEmailSetupTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-transaction-adapter.js');
const {createNewStaffEmailSetupFirestoreStore}=require(
  '../functions-account-admin/new-staff-email-setup-firestore-store.js');
const {createNewStaffEmailSetupActivationOutcomeTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js');
const {createNewStaffEmailSetupActivationOutcomeFirestoreStore}=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js');
const {createNewStaffEmailSetupActivationCoordinator}=require(
  '../functions-account-admin/new-staff-email-setup-activation-coordinator.js');
const NOW=1_800_000_000,ATTEMPT='b'.repeat(64),denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];this.callbacks=0;
    this.responseLoss=false;this.loseOutcomeResponse=false;this.afterCommit=null;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  snapshot(path){const value=this.value(path);return {exists:value!==null,data:()=>clone(value)};}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path,
    get:async()=>{this.paths.push(['outside-get',path]);return this.snapshot(path);}};}};}
  async runTransaction(callback){for(let attempt=0;attempt<5;attempt++){
    this.callbacks++;const reads=new Map(),writes=[];
    const tx={get:async ref=>{this.paths.push(['get',ref.path]);
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        return this.snapshot(ref.path);},
      create:(ref,value)=>{this.paths.push(['create',ref.path]);
        writes.push(['create',ref.path,clone(value)]);},
      update:(ref,value)=>{this.paths.push(['update',ref.path]);
        writes.push(['update',ref.path,clone(value)]);}};
    const result=await callback(tx);
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
      throw Error('precondition');
    for(const [,path,value] of writes)this.put(path,value);
    if(this.afterCommit){const hook=this.afterCommit;this.afterCommit=null;
      await hook(this,writes);}
    const outcomeWrite=writes.some(([,path])=>path.startsWith(
      'staffSetupEmailSetupOutcomes/'));
    if(this.responseLoss||this.loseOutcomeResponse&&outcomeWrite){
      this.responseLoss=false;this.loseOutcomeResponse=false;throw Error('response loss');}
    return result;
  }throw Error('conflict');}
}

async function fixture(){
  const firestore=new FakeFirestore();let currentAuth,enableCalls=0,now=NOW;
  let providerMode='ok',failFreshEnabledReadOnce=false;
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const creationFence=provenance.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW}).nextRecord;
  const createReceipt={source:'acknowledged-createUser-result',
    operationId:creationFence.operationId,uid:creationFence.targetUid,
    email:creationFence.targetEmail,authCreatedAt:NOW*1000};
  currentAuth={uid:creationFence.targetUid,email:creationFence.targetEmail,
    createdAt:NOW*1000,disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:creationFence,createReceipt,
    currentAuth,now:NOW}),origin=confirmed.nextRecord;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  firestore.put(`staffSetupProvenance/${origin.operationId}`,origin);
  firestore.put(`staffSetupAudit/${origin.operationId}_3`,confirmed.event);
  firestore.put(`users/${origin.targetUid}`,profile);
  firestore.put('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const setupStore=createNewStaffEmailSetupFirestoreStore({firestore});
  const getTargetAuth=async()=>{if(failFreshEnabledReadOnce&&currentAuth.disabled===false){
      failFreshEnabledReadOnce=false;throw Error('fresh Auth read unavailable');}
    return clone(currentAuth);};
  const setupFence=createNewStaffEmailSetupTransactionAdapter({db:setupStore,
    getIssuerAuth:async()=>({uid:'admin-1',email:'admin@example.com',disabled:false,
      emailVerified:true,createdAt:(NOW-10_000)*1000,
      enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]}),getTargetAuth,
    nowSeconds:()=>now});
  const input={operationId:origin.operationId,issuer,createReceipt,
    invitationSecret:'S'.repeat(43),activationAttemptId:ATTEMPT};
  const reservation=await setupFence.reserve(input);
  const outcomeStore=createNewStaffEmailSetupActivationOutcomeFirestoreStore({firestore});
  const outcomeAdapter=createNewStaffEmailSetupActivationOutcomeTransactionAdapter({
    db:outcomeStore,getTargetAuth,nowSeconds:()=>now});
  const authProvider={enableDisabledAccount:async request=>{enableCalls++;
      assert.deepEqual(request,{uid:origin.targetUid,email:origin.targetEmail,disabled:false});
      if(providerMode==='loss')throw Error('provider response lost');
      currentAuth={...currentAuth,disabled:false};
      if(providerMode==='malformed')return {uid:'wrong',email:origin.targetEmail,
        createdAt:origin.authCreatedAt,disabled:false};
      return {uid:origin.targetUid,email:origin.targetEmail,createdAt:origin.authCreatedAt,
        disabled:false};}};
  const makeCoordinator=()=>createNewStaffEmailSetupActivationCoordinator({setupFence,
    authProvider,outcomeAdapter}),coordinator=makeCoordinator();
  const outcomeId=outcomePolicy.outcomeIdFor(reservation.setupId,ATTEMPT);
  return {firestore,coordinator,makeCoordinator,input,origin,profile,reservation,outcomeId,
    enableCalls:()=>enableCalls,setNow:value=>{now=value;},
    setProvider:value=>{providerMode=value;},failFreshRead:()=>{failFreshEnabledReadOnce=true;},
    setCurrentAuth:value=>{currentAuth=clone(value);},currentAuth:()=>clone(currentAuth)};
}

test('actual stores and adapters permit one acknowledged enable then persist outcome',async()=>{
  const f=await fixture(),setupPath=`staffSetupEmailSetups/${f.reservation.setupId}`;
  const profileBefore=f.firestore.value(`users/${f.origin.targetUid}`);
  const result=await f.coordinator.execute(f.input);
  assert.equal(result.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(f.enableCalls(),1);
  assert.equal(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`).status,
    'enable-acknowledged-setup-window');
  assert.equal(f.firestore.value(`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`).transition,
    'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(f.firestore.value(setupPath).status,'activation-outcome-unknown');
  assert.deepEqual(f.firestore.value(`users/${f.origin.targetUid}`),profileBefore);
});

test('actual concurrent composition has one enable and one observation',async()=>{
  const f=await fixture(),values=await Promise.all([
    f.coordinator.execute(f.input),f.coordinator.execute(f.input)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  assert.equal(f.enableCalls(),1);
});

test('actual ambiguous fence commit cannot be converted into enable authority',async()=>{
  const f=await fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.coordinator.execute(f.input),denial);
  assert.equal(f.enableCalls(),0);
  assert.equal((await f.coordinator.execute(f.input)).decision,'OBSERVE_ONLY');
  assert.equal(f.enableCalls(),0);
});

test('actual outcome response loss retries persistence without repeating enable',async()=>{
  const f=await fixture();f.firestore.loseOutcomeResponse=true;
  await assert.rejects(f.coordinator.execute(f.input),denial);
  assert.equal(f.enableCalls(),1);
  assert.equal((await f.coordinator.execute(f.input)).decision,'OBSERVE_ONLY');
  assert.equal(f.enableCalls(),1);
  assert.notEqual(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
});

test('actual replay blocks issuer profile target and Auth drift before enable',async()=>{
  const mutations=[
    f=>f.firestore.put('users/admin-1',{
      ...f.firestore.value('users/admin-1'),disabled:true}),
    f=>f.firestore.put(`users/${f.origin.targetUid}`,{
      ...f.firestore.value(`users/${f.origin.targetUid}`),disabled:false}),
    f=>f.setCurrentAuth({...f.currentAuth(),disabled:false}),
    f=>f.setCurrentAuth({...f.currentAuth(),email:'changed@example.com'}),
  ];
  for(const mutate of mutations){const f=await fixture();
    f.firestore.afterCommit=async()=>mutate(f);
    await assert.rejects(f.coordinator.execute(f.input),denial);
    assert.equal(f.enableCalls(),0);
    assert.equal(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
  }
});

test('actual activation deadline crossing between winner and replay blocks enable',async()=>{
  const f=await fixture();f.firestore.afterCommit=async()=>f.setNow(NOW+901);
  await assert.rejects(f.coordinator.execute(f.input),denial);
  assert.equal(f.enableCalls(),0);
  assert.equal(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
});

test('actual provider ambiguity or malformed acknowledgement never retries enable',async()=>{
  for(const mode of ['loss','malformed']){const f=await fixture();f.setProvider(mode);
    await assert.rejects(f.coordinator.execute(f.input),denial);
    if(mode==='loss')assert.equal((await f.coordinator.execute(f.input)).decision,
      'OBSERVE_ONLY');
    else await assert.rejects(f.coordinator.execute(f.input),denial);
    assert.equal(f.enableCalls(),1,mode);
    assert.equal(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
  }
});

test('actual failed post-enable Auth read recovers retained receipt without re-enable',async()=>{
  const f=await fixture();f.failFreshRead();
  await assert.rejects(f.coordinator.execute(f.input),denial);
  assert.equal(f.enableCalls(),1);
  const recovered=await f.coordinator.execute(f.input);
  assert.equal(recovered.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(f.enableCalls(),1);
  assert.notEqual(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
});

test('multiple coordinator instances share durable fence and permit one enable',async()=>{
  const f=await fixture(),other=f.makeCoordinator();
  const values=await Promise.all([f.coordinator.execute(f.input),other.execute(f.input)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  assert.equal(f.enableCalls(),1);
  assert.notEqual(f.firestore.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
});
