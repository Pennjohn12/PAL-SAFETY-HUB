import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const policy=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffDisabledOriginFinalizationTransactionAdapter}=require(
  '../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js');
const NOW=1_800_000_000,HMAC_KEY=Buffer.alloc(32,0x37),denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);
const fp=key=>crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0').update(key).digest('hex');
const emailDigest=email=>crypto.createHmac('sha256',HMAC_KEY).update(email).digest('hex');

class FakeDb{
  constructor(){this.docs=new Map();this.revisions=new Map();this.callbacks=0;
    this.responseLoss=false;this.beforeCommit=null;this.failCreatePath=null;this.afterGet=null;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async runTransaction(callback){
    for(let attempt=0;attempt<5;attempt++){
      this.callbacks++;const reads=new Map(),writes=[];
      const tx={get:async path=>{if(!reads.has(path))reads.set(path,this.revisions.get(path)||0);
        const value=this.value(path);if(this.afterGet)await this.afterGet(path);return value;},
      update:(path,value)=>writes.push(['update',path,clone(value)]),
      create:(path,value)=>{if(path===this.failCreatePath)throw Error('injected create failure');
        writes.push(['create',path,clone(value)]);}};
      const result=await callback(tx);
      if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this,writes);}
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
  const db=new FakeDb();let now=NOW;
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=policy.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new.person@example.com',intendedRole:'office',
    idempotencyKey:'request_123456789',now:NOW}).nextRecord;
  const fenced=policy.fenceCreation({reservation:reserved,issuer:{...issuer,ageSeconds:60},
    issuerCurrent,now:NOW}).nextRecord;
  const digest=emailDigest(fenced.targetEmail);
  const paths={operation:`staffSetupProvenance/${fenced.operationId}`,
    config:'staffSetupConfig/emailClaimHmacV1',
    email:`staffSetupEmailClaims/hmacv1_${digest}`,
    uid:`staffSetupUidClaims/${fenced.targetUid}`,
    audit1:`staffSetupAudit/${fenced.operationId}_1`,
    audit2:`staffSetupAudit/${fenced.operationId}_2`,
    audit3:`staffSetupAudit/${fenced.operationId}_3`,profile:`users/${fenced.targetUid}`};
  db.put(paths.operation,fenced);
  db.put(paths.config,{schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',keyFingerprint:fp(HMAC_KEY),status:'active'});
  db.put(paths.email,{schemaVersion:policy.VERSION,scheme:'hmac-sha256-v1',
    keyId:'p9-staff-email-v1',digest,operationId:fenced.operationId,
    targetUid:fenced.targetUid,intentFingerprint:fenced.intentFingerprint,createdAt:fenced.reservedAt});
  db.put(paths.uid,{schemaVersion:policy.VERSION,targetUid:fenced.targetUid,
    operationId:fenced.operationId,intentFingerprint:fenced.intentFingerprint,
    createdAt:fenced.reservedAt});
  db.put(paths.audit1,{schemaVersion:policy.VERSION,eventId:`${fenced.operationId}_1`,
    operationId:fenced.operationId,actorUid:fenced.issuerUid,transition:'CREATE_RESERVATION',
    occurredAt:fenced.reservedAt,version:1});
  db.put(paths.audit2,{schemaVersion:policy.VERSION,eventId:`${fenced.operationId}_2`,
    operationId:fenced.operationId,actorUid:fenced.issuerUid,transition:'FENCE_CREATION',
    occurredAt:NOW,version:2});
  const receipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000};
  const currentAuth={uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const adapter=createNewStaffDisabledOriginFinalizationTransactionAdapter({db,
    emailHmacKey:HMAC_KEY,nowSeconds:()=>now});
  return {db,adapter,fenced,paths,receipt,currentAuth,setNow:value=>{now=value;}};
}
const input=f=>({operationId:f.fenced.operationId,createReceipt:f.receipt,
  currentAuth:f.currentAuth});

test('atomically confirms marker, immutable v3 audit and denied Employee profile',async()=>{
  const f=fixture();const result=await f.adapter.finalize(input(f));
  assert.deepEqual(result,{decision:'CONFIRM_DISABLED_ORIGIN',
    operationId:f.fenced.operationId,targetUid:f.fenced.targetUid});
  const marker=f.db.value(f.paths.operation),profile=f.db.value(f.paths.profile);
  assert.equal(marker.status,'disabled-origin-confirmed');assert.equal(marker.version,3);
  assert.equal(f.db.value(f.paths.audit3).transition,'CONFIRM_DISABLED_ORIGIN');
  assert.deepEqual(profile,{schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:f.fenced.targetUid,
    email:f.fenced.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:f.fenced.operationId,authCreatedAt:NOW*1000,createdAt:NOW});
});

test('parallel finalization has one writer and one exact observation',async()=>{
  const f=fixture();let arrivals=0,release;const gate=new Promise(resolve=>{release=resolve;});
  const original=f.db.runTransaction.bind(f.db);f.db.runTransaction=callback=>original(async tx=>{
    const result=await callback(tx);arrivals++;if(arrivals===2)release();await gate;return result;});
  const results=await Promise.all([f.adapter.finalize(input(f)),f.adapter.finalize(input(f))]);
  assert.deepEqual(results.map(x=>x.decision).sort(),
    ['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY']);
  assert.equal([...f.db.docs.keys()].filter(path=>path===f.paths.audit3).length,1);
  assert.equal([...f.db.docs.keys()].filter(path=>path===f.paths.profile).length,1);
});

test('same acknowledged receipt survives response loss but mismatches deny',async()=>{
  const f=fixture();f.db.responseLoss=true;
  await assert.rejects(f.adapter.finalize(input(f)),denial);
  assert.equal((await f.adapter.finalize(input(f))).decision,'OBSERVE_ONLY');
  for(const patch of [{operationId:'a'.repeat(64)},{uid:`staff_${'a'.repeat(48)}`},
    {email:'other@example.com'},{authCreatedAt:(NOW+1)*1000}]){
    await assert.rejects(f.adapter.finalize({...input(f),
      createReceipt:{...f.receipt,...patch}}),denial);
  }
  await assert.rejects(f.adapter.finalize({...input(f),currentAuth:{...f.currentAuth,
    emailVerified:true}}),denial);
});

test('profile or audit collision and partial state deny without overwrite',async()=>{
  for(const pathName of ['profile','audit3']){
    const f=fixture();f.db.put(f.paths[pathName],{unrelated:true});
    await assert.rejects(f.adapter.finalize(input(f)),denial);
    assert.equal(f.db.value(f.paths.operation).status,'auth-create-fenced');
    assert.deepEqual(f.db.value(f.paths[pathName]),{unrelated:true});
  }
  const failed=fixture();failed.db.failCreatePath=failed.paths.profile;
  await assert.rejects(failed.adapter.finalize(input(failed)),denial);
  assert.equal(failed.db.value(failed.paths.operation).status,'auth-create-fenced');
  assert.equal(failed.db.value(failed.paths.audit3),null);
});

test('config, claims, prior audits and completed durable evidence are exact',async()=>{
  for(const [pathName,patch] of [['config',{status:'disabled'}],['email',{targetUid:'wrong'}],
    ['uid',{operationId:'a'.repeat(64)}],['audit1',{version:2}],['audit2',{transition:'OTHER'}]]){
    const f=fixture();f.db.put(f.paths[pathName],{...f.db.value(f.paths[pathName]),...patch});
    await assert.rejects(f.adapter.finalize(input(f)),denial);
    assert.equal(f.db.value(f.paths.operation).status,'auth-create-fenced');
  }
  const completed=fixture();await completed.adapter.finalize(input(completed));
  completed.db.put(completed.paths.profile,{...completed.db.value(completed.paths.profile),
    accountState:'active'});
  await assert.rejects(completed.adapter.finalize(input(completed)),denial);
  for(const missing of ['profile','audit3']){
    const partial=fixture();await partial.adapter.finalize(input(partial));
    partial.db.docs.delete(partial.paths[missing]);
    await assert.rejects(partial.adapter.finalize(input(partial)),denial);
  }
});

test('key identity is copied and split-key finalizers deny',async()=>{
  const f=fixture(),mutable=Buffer.from(HMAC_KEY);
  const isolated=createNewStaffDisabledOriginFinalizationTransactionAdapter({db:f.db,
    emailHmacKey:mutable,nowSeconds:()=>NOW});mutable.fill(0);
  assert.equal((await isolated.finalize(input(f))).decision,'CONFIRM_DISABLED_ORIGIN');
  const other=fixture();const wrong=createNewStaffDisabledOriginFinalizationTransactionAdapter({
    db:other.db,emailHmacKey:Buffer.alloc(32,0x52),nowSeconds:()=>NOW});
  await assert.rejects(wrong.finalize(input(other)),denial);
  assert.equal(other.db.value(other.paths.operation).status,'auth-create-fenced');
  for(const key of [null,Buffer.alloc(31),Buffer.alloc(33),'secret'])
    assert.throws(()=>createNewStaffDisabledOriginFinalizationTransactionAdapter({db:other.db,
      emailHmacKey:key,nowSeconds:()=>NOW}),TypeError);
});

test('final post-read clock and disabled Auth boundaries deny with zero writes',async()=>{
  for(const authPatch of [{disabled:false},{emailVerified:true},{enrolledFactors:[{uid:'p'}]},
    {uid:`staff_${'b'.repeat(48)}`},{createdAt:(NOW+1)*1000}]){
    const f=fixture();await assert.rejects(f.adapter.finalize({...input(f),
      currentAuth:{...f.currentAuth,...authPatch}}),denial);
    assert.equal(f.db.value(f.paths.operation).status,'auth-create-fenced');
  }
  const late=fixture();late.db.afterGet=async path=>{if(path===late.paths.profile)
    late.setNow(NOW+301);};
  await assert.rejects(late.adapter.finalize(input(late)),denial);
  assert.equal(late.db.value(late.paths.operation).status,'auth-create-fenced');
  assert.equal(late.db.value(late.paths.profile),null);
});

test('request evidence is snapshotted before transaction awaits',async()=>{
  const f=fixture();let release;const gate=new Promise(resolve=>{release=resolve;});
  const original=f.db.runTransaction.bind(f.db);f.db.runTransaction=callback=>original(async tx=>{
    await gate;return callback(tx);});
  const mutable=input(f),pending=f.adapter.finalize(mutable);
  mutable.operationId='a'.repeat(64);mutable.createReceipt.email='attacker@example.com';
  mutable.currentAuth.enrolledFactors.push({uid:'injected'});release();
  assert.equal((await pending).decision,'CONFIRM_DISABLED_ORIGIN');
});

test('malformed factor containers deny before transaction entry',async()=>{
  for(const enrolledFactors of ['',new Set(),{},null]){
    const f=fixture();await assert.rejects(f.adapter.finalize({...input(f),
      currentAuth:{...f.currentAuth,enrolledFactors}}),denial);
    assert.equal(f.db.callbacks,0);assert.equal(f.db.value(f.paths.operation).version,2);
  }
  const valid=fixture();assert.equal((await valid.adapter.finalize(input(valid))).decision,
    'CONFIRM_DISABLED_ORIGIN');
  assert.ok(valid.db.callbacks>0);
});

test('surface has no provider, enablement, adoption, deletion or query path',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','createUser(','getUser(','getUserByEmail(',
    'deleteUser(','updateUser(','tx.delete(','.where(','.listDocuments(','disabled:false'])
    assert.equal(source.includes(forbidden),false,forbidden);
  assert.equal(source.includes('functions-account-admin/index.js'),false);
});
