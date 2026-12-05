import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const policy=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffDisabledOriginFinalizationTransactionAdapter}=require(
  '../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js');
const {createNewStaffDisabledOriginFinalizationFirestoreStore}=require(
  '../functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js');
const NOW=1_800_000_000,HMAC_KEY=Buffer.alloc(32,0x37),denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);
const digest=email=>crypto.createHmac('sha256',HMAC_KEY).update(email).digest('hex');
const fingerprint=()=>crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0').update(HMAC_KEY).digest('hex');

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];
    this.beforeCommit=null;this.beforeGet=null;this.responseLoss=false;this.callbacks=0;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  collection(name){return {doc:id=>({path:`${name}/${id}`})};}
  snapshot(path){const value=this.value(path);return {exists:value!==null,data:()=>clone(value)};}
  async runTransaction(callback){
    for(let attempt=0;attempt<5;attempt++){
      this.callbacks++;const reads=new Map(),writes=[];
      const tx={get:async ref=>{this.paths.push(['get',ref.path]);
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        if(this.beforeGet)await this.beforeGet(ref.path);
        return this.snapshot(ref.path);},
      update:(ref,value)=>{this.paths.push(['update',ref.path]);
        writes.push(['update',ref.path,clone(value)]);},
      create:(ref,value)=>{this.paths.push(['create',ref.path]);
        writes.push(['create',ref.path,clone(value)]);}};
      const result=await callback(tx);
      if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
      if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
      if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
        throw Error('precondition');
      for(const [,path,value] of writes)this.put(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('response loss');}
      return result;
    }throw Error('conflict');
  }
}
function fixture(){
  const firestore=new FakeFirestore();let now=NOW;
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const current={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=policy.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent:current,
    targetEmail:'new.person@example.com',intendedRole:'office',
    idempotencyKey:'request_123456789',now:NOW}).nextRecord;
  const fencedDecision=policy.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent:current,now:NOW});
  const fenced=fencedDecision.nextRecord,mail=digest(fenced.targetEmail);
  const paths={operation:`staffSetupProvenance/${fenced.operationId}`,
    config:'staffSetupConfig/emailClaimHmacV1',
    email:`staffSetupEmailClaims/hmacv1_${mail}`,
    uid:`staffSetupUidClaims/${fenced.targetUid}`,
    audit1:`staffSetupAudit/${fenced.operationId}_1`,
    audit2:`staffSetupAudit/${fenced.operationId}_2`,
    audit3:`staffSetupAudit/${fenced.operationId}_3`,profile:`users/${fenced.targetUid}`};
  firestore.put(paths.operation,fenced);
  firestore.put(paths.config,{schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',
    scheme:'hmac-sha256-v1',keyId:'p9-staff-email-v1',keyFingerprint:fingerprint(),status:'active'});
  firestore.put(paths.email,{schemaVersion:policy.VERSION,scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',digest:mail,operationId:fenced.operationId,
    targetUid:fenced.targetUid,intentFingerprint:fenced.intentFingerprint,createdAt:fenced.reservedAt});
  firestore.put(paths.uid,{schemaVersion:policy.VERSION,targetUid:fenced.targetUid,
    operationId:fenced.operationId,intentFingerprint:fenced.intentFingerprint,
    createdAt:fenced.reservedAt});
  firestore.put(paths.audit1,{schemaVersion:policy.VERSION,eventId:`${fenced.operationId}_1`,
    operationId:fenced.operationId,actorUid:fenced.issuerUid,transition:'CREATE_RESERVATION',
    occurredAt:fenced.reservedAt,version:1});
  firestore.put(paths.audit2,fencedDecision.event);
  const store=createNewStaffDisabledOriginFinalizationFirestoreStore({firestore});
  const adapter=createNewStaffDisabledOriginFinalizationTransactionAdapter({db:store,
    emailHmacKey:HMAC_KEY,nowSeconds:()=>now});
  const input={operationId:fenced.operationId,
    createReceipt:{source:'acknowledged-createUser-result',operationId:fenced.operationId,
      uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000},
    currentAuth:{uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
      disabled:true,emailVerified:false,enrolledFactors:[]}};
  return {firestore,store,adapter,fenced,paths,input,setNow:value=>{now=value;}};
}

test('actual adapter/store composition writes only exact operation audit and profile',async()=>{
  const f=fixture();const result=await f.adapter.finalize(f.input);
  assert.equal(result.decision,'CONFIRM_DISABLED_ORIGIN');
  assert.deepEqual(f.firestore.paths.filter(([kind])=>kind!=='get'),[
    ['update',f.paths.operation],['create',f.paths.audit3],['create',f.paths.profile]]);
  assert.equal(f.firestore.value(f.paths.operation).version,3);
  assert.equal(f.firestore.value(f.paths.profile).disabled,true);
});

test('malformed canonical operation stops after its sole initial read',async()=>{
  const f=fixture();f.firestore.put(f.paths.operation,{...f.fenced,extra:true});
  await assert.rejects(f.adapter.finalize(f.input),denial);
  assert.deepEqual(f.firestore.paths,[['get',f.paths.operation]]);
  assert.equal(f.firestore.value(f.paths.profile),null);
});

test('profile or audit collision aborts the atomic transaction',async()=>{
  for(const pathName of ['profile','audit3']){
    const f=fixture();f.firestore.put(f.paths[pathName],{unrelated:true});
    await assert.rejects(f.adapter.finalize(f.input),denial);
    assert.equal(f.firestore.value(f.paths.operation).version,2);
    assert.deepEqual(f.firestore.value(f.paths[pathName]),{unrelated:true});
  }
});

test('native callback retry recreates binding and rereads every exact row',async()=>{
  const f=fixture();f.firestore.beforeCommit=async db=>db.put(f.paths.config,
    db.value(f.paths.config));
  const result=await f.adapter.finalize(f.input);
  assert.equal(result.decision,'CONFIRM_DISABLED_ORIGIN');assert.equal(f.firestore.callbacks,2);
  assert.equal(f.firestore.paths.filter(([kind,path])=>kind==='get'
    &&path===f.paths.operation).length,2);
});

test('response loss recovers only as exact completed observation',async()=>{
  const f=fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.adapter.finalize(f.input),denial);
  assert.equal(f.firestore.value(f.paths.operation).version,3);
  const replay=await f.adapter.finalize(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(f.firestore.paths.filter(([kind,path])=>kind==='create'
    &&path===f.paths.audit3).length,1);
});

test('store refuses alternate reads, write order and partial write sets',async()=>{
  const f=fixture();
  await assert.rejects(f.store.runTransaction(async tx=>tx.get(f.paths.profile)),denial);
  await assert.rejects(f.store.runTransaction(async tx=>{
    const record=await tx.get(f.paths.operation);tx.update(f.paths.operation,record);
  }),denial);
  assert.equal(f.firestore.value(f.paths.operation).version,2);
});

function delayedGet(firestore,heldPath){
  let release,startedResolve;const wait=new Promise(resolve=>{release=resolve;});
  const started=new Promise(resolve=>{startedResolve=resolve;});
  firestore.beforeGet=async path=>{if(path===heldPath){startedResolve();await wait;}};
  return {started,release};
}

test('overlapping initial operation reads poison the callback',async()=>{
  const f=fixture(),gate=delayedGet(f.firestore,f.paths.operation);
  await assert.rejects(f.store.runTransaction(async tx=>{
    const first=tx.get(f.paths.operation);await gate.started;
    const second=tx.get(`staffSetupProvenance/${'a'.repeat(64)}`);gate.release();
    await Promise.allSettled([first,second]);
  }),denial);
  assert.deepEqual(f.firestore.paths,[['get',f.paths.operation]]);
});

test('overlapping duplicate read poisons even when rejection is caught',async()=>{
  const f=fixture(),gate=delayedGet(f.firestore,f.paths.operation);
  await assert.rejects(f.store.runTransaction(async tx=>{
    const first=tx.get(f.paths.operation);await gate.started;
    await tx.get(f.paths.operation).catch(()=>{});gate.release();await first.catch(()=>{});
  }),denial);
  assert.deepEqual(f.firestore.paths,[['get',f.paths.operation]]);
});

test('competing email paths reserve one slot before native await',async()=>{
  const f=fixture();
  await assert.rejects(f.store.runTransaction(async tx=>{
    await tx.get(f.paths.operation);
    const gate=delayedGet(f.firestore,f.paths.email),first=tx.get(f.paths.email);
    await gate.started;
    const other=tx.get(`staffSetupEmailClaims/hmacv1_${'a'.repeat(64)}`);
    gate.release();await Promise.allSettled([first,other]);
  }),denial);
  assert.equal(f.firestore.paths.filter(([kind,path])=>kind==='get'
    &&path.startsWith('staffSetupEmailClaims/')).length,1);
});

test('write while a required read is pending poisons without native writes',async()=>{
  const f=fixture();
  await assert.rejects(f.store.runTransaction(async tx=>{
    const record=await tx.get(f.paths.operation);
    const gate=delayedGet(f.firestore,f.paths.config),pending=tx.get(f.paths.config);
    await gate.started;
    try{tx.update(f.paths.operation,{...record,status:'disabled-origin-confirmed',version:3,
      authCreatedAt:NOW*1000,receiptHash:'a'.repeat(64)});}catch{}
    gate.release();await pending.catch(()=>{});
  }),denial);
  assert.equal(f.firestore.paths.some(([kind])=>kind==='update'||kind==='create'),false);
  assert.equal(f.firestore.value(f.paths.operation).version,2);
});

test('store is unwired and contains no transition policy or provider surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js',
    import.meta.url),'utf8');
  for(const forbidden of ['new-staff-provenance-policy','confirmDisabledCreation','firebase-admin',
    'createUser(','getUser(','updateUser(','deleteUser(','.where(','.listDocuments('])
    assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-disabled-origin-finalization-firestore-store'),false);
});
