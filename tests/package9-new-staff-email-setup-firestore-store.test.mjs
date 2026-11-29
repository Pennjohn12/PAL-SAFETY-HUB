import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffEmailSetupTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-transaction-adapter.js');
const {createNewStaffEmailSetupFirestoreStore}=require(
  '../functions-account-admin/new-staff-email-setup-firestore-store.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];
    this.beforeCommit=null;this.beforeGet=null;this.responseLoss=false;this.callbacks=0;}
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
        if(this.beforeGet)await this.beforeGet(ref.path);return this.snapshot(ref.path);},
      create:(ref,value)=>{this.paths.push(['create',ref.path]);
        writes.push(['create',ref.path,clone(value)]);},
      update:(ref,value)=>{this.paths.push(['update',ref.path]);
        writes.push(['update',ref.path,clone(value)]);}};
    const result=await callback(tx);
    if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
      throw Error('precondition');
    for(const [,path,value] of writes)this.put(path,value);
    if(this.responseLoss){this.responseLoss=false;throw Error('response loss');}
    return result;
  }throw Error('conflict');}
}

function fixture(){
  const firestore=new FakeFirestore();let now=NOW;
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const fenced=provenance.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW}).nextRecord;
  const createReceipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000};
  const currentAuth={uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt,
    currentAuth,now:NOW});const origin=confirmed.nextRecord;
  const paths={origin:`staffSetupProvenance/${origin.operationId}`,
    audit3:`staffSetupAudit/${origin.operationId}_3`,target:`users/${origin.targetUid}`,
    issuer:'users/admin-1',claim:`staffSetupEmailSetupClaims/${origin.operationId}`};
  firestore.put(paths.origin,origin);firestore.put(paths.audit3,confirmed.event);
  firestore.put(paths.target,{schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW});
  firestore.put(paths.issuer,{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const store=createNewStaffEmailSetupFirestoreStore({firestore});
  const adapter=createNewStaffEmailSetupTransactionAdapter({db:store,
    getIssuerAuth:async()=>({uid:'admin-1',email:'admin@example.com',disabled:false,
      emailVerified:true,createdAt:(NOW-10_000)*1000,
      enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]}),
    getTargetAuth:async()=>clone(currentAuth),nowSeconds:()=>now});
  const input={operationId:origin.operationId,issuer,createReceipt,
    invitationSecret:'S'.repeat(43)};
  return {firestore,store,adapter,input,origin,paths,setNow:value=>{now=value;}};
}

test('actual store composition atomically reserves exact claim setup and audit',async()=>{
  const f=fixture(),result=await f.adapter.reserve(f.input),setup=result.setupId;
  assert.equal(result.decision,'RESERVE_EMAIL_SETUP');
  assert.deepEqual(f.firestore.paths.filter(([kind])=>kind==='create'),[
    ['create',f.paths.claim],['create',`staffSetupEmailSetups/${setup}`],
    ['create',`staffSetupEmailSetupAudit/${setup}_1`]]);
  assert.equal(f.firestore.value(`staffSetupEmailSetups/${setup}`).version,1);
});

test('actual store composition fences one activation and exact replay is read-only',async()=>{
  const f=fixture(),reserved=await f.adapter.reserve(f.input),attempt='b'.repeat(64);
  const first=await f.adapter.fenceActivation({...f.input,activationAttemptId:attempt});
  assert.equal(first.decision,'FENCE_ACTIVATION_ATTEMPT');
  assert.equal(f.firestore.value(`staffSetupEmailSetups/${reserved.setupId}`).version,2);
  const before=f.firestore.paths.length,replay=await f.adapter.fenceActivation({...f.input,
    activationAttemptId:attempt});
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(f.firestore.paths.slice(before).some(([kind])=>kind==='update'||kind==='create'),false);
});

test('parallel reservation has one writer and one observer under native retry',async()=>{
  const f=fixture(),results=await Promise.all([
    f.adapter.reserve(f.input),f.adapter.reserve(f.input)]);
  assert.deepEqual(results.map(value=>value.decision).sort(),
    ['OBSERVE_ONLY','RESERVE_EMAIL_SETUP']);
  assert.equal(f.firestore.value(f.paths.claim).operationId,f.origin.operationId);
});

test('native callback retry recreates binding and response loss only permits replay',async()=>{
  const retry=fixture();retry.firestore.beforeCommit=async db=>db.put(retry.paths.issuer,
    db.value(retry.paths.issuer));
  assert.equal((await retry.adapter.reserve(retry.input)).decision,'RESERVE_EMAIL_SETUP');
  assert.equal(retry.firestore.callbacks,2);

  const lost=fixture();lost.firestore.responseLoss=true;
  await assert.rejects(lost.adapter.reserve(lost.input),denial);
  assert.equal((await lost.adapter.reserve(lost.input)).decision,'OBSERVE_ONLY');
  assert.equal(lost.firestore.paths.filter(([kind,path])=>kind==='create'
    &&path===lost.paths.claim).length,1);
});

async function readBase(tx,f){
  await tx.get(f.paths.origin);await Promise.all([tx.get(f.paths.audit3),
    tx.get(f.paths.target),tx.get(f.paths.issuer),tx.get(f.paths.claim)]);
}

test('external read is provenance-only and transaction requires origin first',async()=>{
  const f=fixture();await assert.rejects(f.store.get(f.paths.target),denial);
  await assert.rejects(f.store.runTransaction(async tx=>tx.get(f.paths.claim)),denial);
  assert.deepEqual(f.firestore.paths,[]);
});

test('duplicate, competing and caught invalid reads poison the callback',async()=>{
  for(const mode of ['duplicate-origin','competing-setup']){
    const f=fixture();await assert.rejects(f.store.runTransaction(async tx=>{
      const origin=await tx.get(f.paths.origin);
      if(mode==='duplicate-origin')await tx.get(f.paths.origin).catch(()=>{});
      else await tx.get(`staffSetupEmailSetups/${'a'.repeat(64)}`).catch(()=>{});
      return origin;
    }),denial);
    assert.equal(f.firestore.paths.some(([kind])=>kind==='create'||kind==='update'),false);
  }
});

test('read slots reserve before await and changed origin binding denies derived reads',async()=>{
  const overlap=fixture();let release,startedResolve;
  const wait=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{
    startedResolve=resolve;});
  overlap.firestore.beforeGet=async path=>{if(path===overlap.paths.origin){startedResolve();await wait;}};
  await assert.rejects(overlap.store.runTransaction(async tx=>{
    const first=tx.get(overlap.paths.origin);await started;
    await tx.get(overlap.paths.origin).catch(()=>{});release();await first.catch(()=>{});
  }),denial);
  assert.equal(overlap.firestore.paths.filter(([kind])=>kind==='get').length,1);

  const changed=fixture();changed.firestore.put(changed.paths.origin,
    {...changed.origin,targetUid:'../target'});
  await assert.rejects(changed.adapter.reserve(changed.input),denial);
  assert.deepEqual(changed.firestore.paths,[['outside-get',changed.paths.origin]]);

  const drift=fixture();let changedOnce=false;
  drift.firestore.beforeGet=async path=>{if(!changedOnce&&path===drift.paths.origin){
    changedOnce=true;drift.firestore.put(path,{...drift.origin,
      targetUid:`staff_${'a'.repeat(48)}`});}};
  await assert.rejects(drift.adapter.reserve(drift.input),denial);
  assert.deepEqual(drift.firestore.paths,[['outside-get',drift.paths.origin],
    ['get',drift.paths.origin]]);
});

test('claim-bound setup read slot is reserved before its native await',async()=>{
  const f=fixture(),reserved=await f.adapter.reserve(f.input);
  const setupPath=`staffSetupEmailSetups/${reserved.setupId}`;
  let release,startedResolve;const wait=new Promise(resolve=>{release=resolve;});
  const started=new Promise(resolve=>{startedResolve=resolve;});
  f.firestore.beforeGet=async path=>{if(path===setupPath){startedResolve();await wait;}};
  await assert.rejects(f.store.runTransaction(async tx=>{
    await readBase(tx,f);const first=tx.get(setupPath);await started;
    await tx.get(setupPath).catch(()=>{});release();await first.catch(()=>{});
  }),denial);
  assert.equal(f.firestore.paths.filter(([kind,path])=>kind==='get'&&path===setupPath).length,1);
});

test('partial or wrong-order reserve writes abort atomically',async()=>{
  const f=fixture();await assert.rejects(f.store.runTransaction(async tx=>{
    await readBase(tx,f);
    tx.create(f.paths.claim,{schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',
      operationId:f.origin.operationId,setupId:'a'.repeat(64),createdAt:NOW});
  }),denial);
  assert.equal(f.firestore.value(f.paths.claim),null);

  const wrong=fixture();await assert.rejects(wrong.store.runTransaction(async tx=>{
    await readBase(tx,wrong);tx.create(`staffSetupEmailSetups/${'a'.repeat(64)}`,{});
  }),denial);
  assert.equal(wrong.firestore.value(wrong.paths.claim),null);

  const activation=fixture(),reserved=await activation.adapter.reserve(activation.input);
  const setupPath=`staffSetupEmailSetups/${reserved.setupId}`;
  await assert.rejects(activation.store.runTransaction(async tx=>{
    await readBase(tx,activation);
    const [setup]=await Promise.all([tx.get(setupPath),
      tx.get(`staffSetupEmailSetupAudit/${reserved.setupId}_1`),
      tx.get(`staffSetupEmailSetupAudit/${reserved.setupId}_2`)]);
    tx.update(setupPath,{...setup,version:2,status:'activation-outcome-unknown',
      activationAttemptId:'b'.repeat(64),activationStartedAt:NOW,enableOutcome:'unknown'});
  }),denial);
  assert.equal(activation.firestore.value(setupPath).version,1);
});

test('store is unwired and has no query delete provider link or enablement surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-firestore-store.js',import.meta.url),'utf8');
  for(const forbidden of ['new-staff-email-setup-activation-policy','firebase-admin',
    '.where(','.listDocuments(','delete(','createUser(','updateUser(','generatePasswordResetLink'])
    assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-email-setup-firestore-store'),false);
});
