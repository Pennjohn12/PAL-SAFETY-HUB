import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const outcomePolicy=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js');
const {createNewStaffEmailSetupActivationOutcomeTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js');
const {createNewStaffEmailSetupActivationOutcomeFirestoreStore}=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js');

const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];this.callbacks=0;
    this.beforeCommit=null;this.beforeGet=null;this.responseLoss=false;this.failAfterWrites=0;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  remove(path){this.docs.delete(path);this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  snapshot(path){const value=this.value(path);return {exists:value!==null,data:()=>clone(value)};}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path,
    get:async()=>{this.paths.push(['outside-get',path]);return this.snapshot(path);}};}};}
  async runTransaction(callback){for(let attempt=0;attempt<5;attempt++){
    this.callbacks++;const reads=new Map(),writes=[];
    const tx={get:async ref=>{this.paths.push(['get',ref.path]);
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        if(this.beforeGet)await this.beforeGet(ref.path);return this.snapshot(ref.path);},
      create:(ref,value)=>{this.paths.push(['create',ref.path]);
        writes.push([ref.path,clone(value)]);}};
    const result=await callback(tx);
    if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    if(this.failAfterWrites&&writes.length>=this.failAfterWrites)throw Error('commit failure');
    if(writes.some(([path])=>this.docs.has(path)))throw Error('create precondition');
    for(const [path,value] of writes)this.put(path,value);
    if(this.responseLoss){this.responseLoss=false;throw Error('response loss');}
    return result;
  }throw Error('conflict');}
}

function fixture(){
  const firestore=new FakeFirestore();let now=NOW+2;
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
  const disabledAuth={uid:creationFence.targetUid,email:creationFence.targetEmail,
    createdAt:NOW*1000,disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:creationFence,createReceipt,
    currentAuth:disabledAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const invitationSecret='S'.repeat(43);
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt,
    currentAuth:disabledAuth,audit3:originAudit,profile,issuer,issuerCurrent,
    invitationSecret,now:NOW});
  const activation=setupPolicy.fenceActivationAttempt({origin,createReceipt,
    currentAuth:disabledAuth,audit3:originAudit,profile,issuer,issuerCurrent,invitationSecret,
    setup:reservation.nextRecord,activationAttemptId:'b'.repeat(64),now:NOW+1});
  const setup=activation.nextRecord;
  const paths={origin:`staffSetupProvenance/${origin.operationId}`,
    originAudit:`staffSetupAudit/${origin.operationId}_3`,profile:`users/${origin.targetUid}`,
    claim:`staffSetupEmailSetupClaims/${origin.operationId}`,
    setup:`staffSetupEmailSetups/${setup.setupId}`,
    audit1:`staffSetupEmailSetupAudit/${setup.setupId}_1`,
    audit2:`staffSetupEmailSetupAudit/${setup.setupId}_2`};
  firestore.put(paths.origin,origin);firestore.put(paths.originAudit,originAudit);
  firestore.put(paths.profile,profile);
  firestore.put(paths.claim,{schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',
    operationId:origin.operationId,setupId:setup.setupId,createdAt:setup.createdAt});
  firestore.put(paths.setup,setup);firestore.put(paths.audit1,reservation.event);
  firestore.put(paths.audit2,activation.event);
  const outcomeId=outcomePolicy.outcomeIdFor(setup.setupId,setup.activationAttemptId);
  paths.outcome=`staffSetupEmailSetupOutcomes/${outcomeId}`;
  paths.outcomeAudit=`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`;
  const currentAuth={...disabledAuth,disabled:false};
  const providerEnableResult={source:'acknowledged-updateUser-disabled-false-result',
    operationId:origin.operationId,setupId:setup.setupId,
    activationAttemptId:setup.activationAttemptId,uid:setup.targetUid,
    email:setup.targetEmail,authCreatedAt:setup.targetAuthCreatedAt,disabled:false};
  const store=createNewStaffEmailSetupActivationOutcomeFirestoreStore({firestore});
  const adapter=createNewStaffEmailSetupActivationOutcomeTransactionAdapter({db:store,
    getTargetAuth:async()=>clone(currentAuth),nowSeconds:()=>now});
  const input={operationId:origin.operationId,issuerUid:origin.issuerUid,createReceipt,
    providerEnableResult};
  return {firestore,store,adapter,input,origin,originAudit,profile,setup,paths,outcomeId,
    currentAuth,setNow:value=>{now=value;}};
}

test('actual store composition creates only exact outcome and immutable audit',async()=>{
  const f=fixture(),result=await f.adapter.decide(f.input);
  assert.equal(result.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.deepEqual(f.firestore.paths.filter(([kind])=>kind==='create'),[
    ['create',f.paths.outcome],['create',f.paths.outcomeAudit]]);
  assert.equal(f.firestore.value(f.paths.outcome).setupId,f.setup.setupId);
  assert.equal(f.firestore.value(f.paths.outcomeAudit).transition,
    'CONFIRM_LIMITED_SETUP_WINDOW');
});

test('actual composition exact replay is read-only and suppresses confirmation',async()=>{
  const f=fixture();await f.adapter.decide(f.input);const before=f.firestore.paths.length;
  const replay=await f.adapter.decide(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(replay.setupWindowConfirmed,false);
  assert.equal(f.firestore.paths.slice(before).some(([kind])=>kind==='create'),false);
});

test('parallel composition has one creator and one observer after native retry',async()=>{
  const f=fixture(),values=await Promise.all([f.adapter.decide(f.input),
    f.adapter.decide(f.input)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  assert.equal(f.firestore.callbacks>=2,true);
  assert.notEqual(f.firestore.value(f.paths.outcome),null);
});

test('parallel setup and audit reads validate regardless of completion order',async()=>{
  const f=fixture();let release,startedResolve;
  const wait=new Promise(resolve=>{release=resolve;});
  const started=new Promise(resolve=>{startedResolve=resolve;});
  f.firestore.beforeGet=async path=>{if(path===f.paths.setup){startedResolve();await wait;}};
  const pending=f.adapter.decide(f.input);await started;
  await new Promise(resolve=>setImmediate(resolve));release();
  assert.equal((await pending).decision,'CONFIRM_LIMITED_SETUP_WINDOW');
});

test('response loss recovers only through exact stored outcome and audit',async()=>{
  const f=fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.adapter.decide(f.input),denial);
  assert.notEqual(f.firestore.value(f.paths.outcome),null);
  assert.equal((await f.adapter.decide(f.input)).decision,'OBSERVE_ONLY');
});

test('atomic commit failure and outcome collision leave no partial repair',async()=>{
  const failed=fixture();failed.firestore.failAfterWrites=2;
  await assert.rejects(failed.adapter.decide(failed.input),denial);
  assert.equal(failed.firestore.value(failed.paths.outcome),null);
  assert.equal(failed.firestore.value(failed.paths.outcomeAudit),null);

  const collision=fixture();collision.firestore.put(collision.paths.outcome,
    {schemaVersion:'collision'});
  await assert.rejects(collision.adapter.decide(collision.input),denial);
  assert.equal(collision.firestore.value(collision.paths.outcomeAudit),null);
});

test('partial persisted outcome or audit denies without replacement',async()=>{
  for(const retained of ['outcome','outcomeAudit']){const f=fixture();
    await f.adapter.decide(f.input);
    f.firestore.remove(retained==='outcome'?f.paths.outcomeAudit:f.paths.outcome);
    const before=clone(f.firestore.value(f.paths[retained]));
    await assert.rejects(f.adapter.decide(f.input),denial);
    assert.deepEqual(f.firestore.value(f.paths[retained]),before);
  }
});

test('store permits only provenance as external read and requires origin first',async()=>{
  const f=fixture();await assert.rejects(f.store.get(f.paths.profile),denial);
  await assert.rejects(f.store.runTransaction(async tx=>tx.get(f.paths.claim)),denial);
  assert.deepEqual(f.firestore.paths,[]);
});

test('duplicate and premature derived reads poison the callback',async()=>{
  for(const mode of ['duplicate-origin','premature-outcome']){const f=fixture();
    await assert.rejects(f.store.runTransaction(async tx=>{
      await tx.get(f.paths.origin);
      if(mode==='duplicate-origin')await tx.get(f.paths.origin).catch(()=>{});
      else await tx.get(f.paths.outcome).catch(()=>{});
    }),denial);
    assert.equal(f.firestore.paths.some(([kind])=>kind==='create'),false);
  }
});

async function readClosure(tx,f){
  await tx.get(f.paths.origin);
  await Promise.all([tx.get(f.paths.originAudit),tx.get(f.paths.profile),tx.get(f.paths.claim)]);
  await Promise.all([tx.get(f.paths.setup),tx.get(f.paths.audit1),tx.get(f.paths.audit2)]);
  await Promise.all([tx.get(f.paths.outcome),tx.get(f.paths.outcomeAudit)]);
}

test('partial or reordered writes abort without native commit',async()=>{
  const partial=fixture();await assert.rejects(partial.store.runTransaction(async tx=>{
    await readClosure(tx,partial);
    const result=outcomePolicy.decideActivationOutcome({setup:partial.setup,
      activationAudit:partial.firestore.value(partial.paths.audit2),origin:partial.origin,
      originAudit:partial.originAudit,profile:partial.profile,
      createReceipt:partial.input.createReceipt,
      providerEnableResult:partial.input.providerEnableResult,currentAuth:partial.currentAuth,
      now:NOW+2});
    tx.create(partial.paths.outcome,result.nextRecord);
  }),denial);
  assert.equal(partial.firestore.value(partial.paths.outcome),null);

  const wrong=fixture();await assert.rejects(wrong.store.runTransaction(async tx=>{
    await readClosure(tx,wrong);tx.create(wrong.paths.outcomeAudit,{});
  }),denial);
  assert.equal(wrong.firestore.value(wrong.paths.outcomeAudit),null);
});

test('read closure rejects drift before either create',async()=>{
  for(const mutate of [
    f=>f.firestore.put(f.paths.originAudit,{...f.originAudit,transition:'ALTERED'}),
    f=>f.firestore.put(f.paths.profile,{...f.profile,disabled:false}),
    f=>f.firestore.put(f.paths.setup,{...f.setup,setupId:'c'.repeat(64)}),
    f=>f.firestore.put(f.paths.audit2,
      {...f.firestore.value(f.paths.audit2),occurredAt:NOW+2}),
  ]){const f=fixture();mutate(f);
    await assert.rejects(f.adapter.decide(f.input),denial);
    assert.equal(f.firestore.value(f.paths.outcome),null);
    assert.equal(f.firestore.value(f.paths.outcomeAudit),null);}
});

test('store is unwired and exposes no query update delete provider link or endpoint',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js',
    import.meta.url),'utf8');
  for(const forbidden of ['new-staff-email-setup-activation-outcome-policy','firebase-admin',
    '.where(','.listDocuments(','tx.update','tx.delete','updateUser(',
    'generatePasswordResetLink','onCall(','onRequest('])assert.equal(source.includes(forbidden),
    false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-email-setup-activation-outcome-firestore-store'),false);
});
