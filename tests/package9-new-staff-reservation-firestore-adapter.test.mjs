import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const policy=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffReservationFirestoreAdapter}=require(
  '../functions-account-admin/new-staff-reservation-firestore-adapter.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
const HMAC_KEY=Buffer.alloc(32,0x37);
const OTHER_HMAC_KEY=Buffer.alloc(32,0x52);
const CONFIG_PATH='staffSetupConfig/emailClaimHmacV1';
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];
    this.responseLoss=false;this.beforeCommit=null;this.afterRead=null;this.inTransaction=false;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  collection(name){return {doc:id=>({path:`${name}/${id}`})};}
  snapshot(path){const value=this.value(path);return {exists:value!==null,data:()=>clone(value)};}
  async runTransaction(callback){
    for(let attempt=0;attempt<5;attempt++){
      const reads=new Map(),writes=[];this.inTransaction=true;
      const tx={get:async ref=>{this.paths.push(['get',ref.path]);
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        const value=this.snapshot(ref.path);if(this.afterRead)await this.afterRead(ref.path);
        return value;},
      create:(ref,value)=>{this.paths.push(['create',ref.path]);
        writes.push([ref.path,clone(value)]);}};
      let result;try{result=await callback(tx);}finally{this.inTransaction=false;}
      if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this,writes);}
      if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
      if(writes.some(([path])=>this.docs.has(path)))throw Error('create collision');
      for(const [path,value] of writes)this.put(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('response loss');}
      return result;
    }throw Error('conflict');
  }
}
const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
  factorUid:'admin-phone',authTime:NOW-60};
const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
  profileDisabled:false,authDisabled:false,emailVerified:true};
const base={issuer,issuerCurrent,targetEmail:'new.person@example.com',intendedRole:'office',
  idempotencyKey:'request_123456789'};
const digest=email=>crypto.createHmac('sha256',HMAC_KEY).update(email).digest('hex');
const fingerprint=key=>crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0','utf8').update(key).digest('hex');
function seedConfig(firestore,key=HMAC_KEY){firestore.put(CONFIG_PATH,{
  schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
  keyId:'p9-staff-email-v1',keyFingerprint:fingerprint(key),status:'active'});}
function fixture(firestore=new FakeFirestore(),key=HMAC_KEY,nowSeconds=()=>NOW){
  if(!firestore.docs.has(CONFIG_PATH))seedConfig(firestore);
  const adapter=createNewStaffReservationFirestoreAdapter({firestore,
    emailHmacKey:key,nowSeconds});
  return {firestore,adapter};
}
function paths(result,email=base.targetEmail){return {
  operation:`staffSetupProvenance/${result.operationId}`,
  email:`staffSetupEmailClaims/hmacv1_${digest(email)}`,
  uid:`staffSetupUidClaims/${result.targetUid}`,
  audit:`staffSetupAudit/${result.operationId}_1`
};}

test('creates operation, keyed email claim, UID claim and v1 audit atomically',async()=>{
  const f=fixture();const result=await f.adapter.reserve(base);const p=paths(result);
  assert.equal(result.decision,'CREATE_RESERVATION');
  assert.equal(f.firestore.value(p.operation).targetUid,result.targetUid);
  assert.deepEqual(f.firestore.value(p.email),{schemaVersion:policy.VERSION,
    scheme:'hmac-sha256-v1',keyId:'p9-staff-email-v1',digest:digest(base.targetEmail),
    operationId:result.operationId,targetUid:result.targetUid,
    intentFingerprint:f.firestore.value(p.operation).intentFingerprint,createdAt:NOW});
  assert.equal(f.firestore.value(p.uid).operationId,result.operationId);
  assert.equal(f.firestore.value(p.audit).transition,'CREATE_RESERVATION');
  assert.equal(JSON.stringify([...f.firestore.docs.values()]).includes(base.targetEmail),true);
  assert.equal(JSON.stringify(f.firestore.value(p.email)).includes(base.targetEmail),false);
});

test('same intent exact replay observes original UID with zero writes',async()=>{
  const f=fixture();const first=await f.adapter.reserve(base);const before=clone([...f.firestore.docs]);
  const replay=await f.adapter.reserve(base);
  assert.deepEqual(replay,{decision:'OBSERVE_ONLY',operationId:first.operationId,
    targetUid:first.targetUid});
  assert.deepEqual([...f.firestore.docs],before);
  assert.equal(f.firestore.paths.filter(([kind])=>kind==='create').length,4);
});

test('changed intent and partial or altered replay state deny without repair',async()=>{
  const changed=fixture();await changed.adapter.reserve(base);
  await assert.rejects(changed.adapter.reserve({...base,intendedRole:'admin'}),denial);
  const partial=fixture();const first=await partial.adapter.reserve(base);const p=paths(first);
  partial.firestore.docs.delete(p.audit);
  await assert.rejects(partial.adapter.reserve(base),denial);
  assert.equal(partial.firestore.value(p.audit),null);
  const altered=fixture();const created=await altered.adapter.reserve(base);const q=paths(created);
  altered.firestore.put(q.email,{...altered.firestore.value(q.email),targetUid:'staff_'+ 'a'.repeat(48)});
  await assert.rejects(altered.adapter.reserve(base),denial);
});

test('distinct keys racing for one canonical email produce one reservation',async()=>{
  const db=new FakeFirestore(),one=fixture(db),two=fixture(db);
  let release;const gate=new Promise(resolve=>{release=resolve;});let arrivals=0;
  const original=db.runTransaction.bind(db);
  db.runTransaction=callback=>original(async tx=>{const result=await callback(tx);
    arrivals++;if(arrivals===2)release();await gate;return result;});
  const results=await Promise.allSettled([one.adapter.reserve(base),
    two.adapter.reserve({...base,idempotencyKey:'request_987654321'})]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(results.filter(x=>x.status==='rejected'&&x.reason.code==='permission-denied').length,1);
  assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupEmailClaims/')).length,1);
  assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,1);
});

test('UID or audit collision and transaction fault commit no partial set',async()=>{
  const uid=fixture();uid.firestore.beforeCommit=async(db,writes)=>{
    const claim=writes.find(([path])=>path.startsWith('staffSetupUidClaims/'));
    db.put(claim[0],{collision:true});
  };
  await assert.rejects(uid.adapter.reserve(base),denial);
  assert.equal([...uid.firestore.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,0);
  const audit=fixture();const preview=policy.reserveCreation({...base,
    issuer:{...base.issuer,ageSeconds:60},existing:null,now:NOW});
  audit.firestore.put(`staffSetupAudit/${preview.operationId}_1`,{collision:true});
  await assert.rejects(audit.adapter.reserve(base),denial);
  assert.equal([...audit.firestore.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,0);
  const fault=fixture();fault.firestore.beforeCommit=async()=>{throw Error('injected');};
  await assert.rejects(fault.adapter.reserve(base),denial);
  assert.deepEqual([...fault.firestore.docs.keys()],[CONFIG_PATH]);
});

test('lost commit response permits only later exact observation',async()=>{
  const f=fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.adapter.reserve(base),denial);
  const replay=await f.adapter.reserve(base);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal([...f.firestore.docs.keys()].filter(x=>x.startsWith('staffSetupAudit/')).length,1);
});

test('HMAC key is exact, copied and never exposed through persisted claims',async()=>{
  for(const key of [null,Buffer.alloc(0),Buffer.alloc(31),Buffer.alloc(33),'secret'])
    assert.throws(()=>createNewStaffReservationFirestoreAdapter({firestore:new FakeFirestore(),
      emailHmacKey:key,nowSeconds:()=>NOW}),TypeError);
  const mutable=Buffer.from(HMAC_KEY);const firestore=new FakeFirestore();
  seedConfig(firestore);
  const adapter=createNewStaffReservationFirestoreAdapter({firestore,emailHmacKey:mutable,
    nowSeconds:()=>NOW});mutable.fill(0);
  const result=await adapter.reserve(base);const row=firestore.value(paths(result).email);
  assert.equal(row.digest,digest(base.targetEmail));
  assert.equal(JSON.stringify([...firestore.docs.values()]).includes(HMAC_KEY.toString('hex')),false);
  assert.throws(()=>createNewStaffReservationFirestoreAdapter({}),TypeError);
});

test('shared immutable key identity denies missing, altered and split-key workers',async()=>{
  const missing=new FakeFirestore();const noConfig=createNewStaffReservationFirestoreAdapter({
    firestore:missing,emailHmacKey:HMAC_KEY,nowSeconds:()=>NOW});
  await assert.rejects(noConfig.reserve(base),denial);assert.equal(missing.docs.size,0);
  for(const patch of [{status:'disabled'},{keyId:'other-key'},
    {keyFingerprint:fingerprint(OTHER_HMAC_KEY)},{extra:true}]){
    const db=new FakeFirestore();seedConfig(db);db.put(CONFIG_PATH,{...db.value(CONFIG_PATH),...patch});
    const adapter=createNewStaffReservationFirestoreAdapter({firestore:db,
      emailHmacKey:HMAC_KEY,nowSeconds:()=>NOW});
    await assert.rejects(adapter.reserve(base),denial);
    assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,0);
  }
  const db=new FakeFirestore();seedConfig(db);const good=fixture(db,HMAC_KEY);
  const wrong=fixture(db,OTHER_HMAC_KEY);
  const results=await Promise.allSettled([good.adapter.reserve(base),
    wrong.adapter.reserve({...base,idempotencyKey:'request_987654321'})]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(results.filter(x=>x.status==='rejected'&&x.reason.code==='permission-denied').length,1);
  assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupEmailClaims/')).length,1);
});

test('request is snapshotted and callback-time freshness is revalidated',async()=>{
  const db=new FakeFirestore();seedConfig(db);let now=NOW,release;
  const gate=new Promise(resolve=>{release=resolve;});
  const original=db.runTransaction.bind(db);db.runTransaction=callback=>original(async tx=>{
    await gate;return callback(tx);});
  const adapter=createNewStaffReservationFirestoreAdapter({firestore:db,
    emailHmacKey:HMAC_KEY,nowSeconds:()=>now});
  const mutable=structuredClone(base),pending=adapter.reserve(mutable);
  mutable.targetEmail='attacker@example.com';mutable.issuer.uid='other-admin';release();
  const result=await pending;assert.equal(db.value(paths(result).operation).targetEmail,base.targetEmail);
  const staleDb=new FakeFirestore();seedConfig(staleDb);let calls=0;
  const stale=createNewStaffReservationFirestoreAdapter({firestore:staleDb,
    emailHmacKey:HMAC_KEY,nowSeconds:()=>++calls===1?NOW:NOW+301});
  await assert.rejects(stale.reserve(base),denial);
  assert.equal([...staleDb.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,0);
});

test('final post-read clock denies crossed reservation and MFA freshness boundaries',async()=>{
  for(const scenario of ['reservation','mfa']){
    const db=new FakeFirestore();let now=NOW;const f=fixture(db,HMAC_KEY,()=>now);
    db.afterRead=async path=>{if(path.startsWith('staffSetupAudit/'))
      now=scenario==='reservation'?NOW+301:NOW+2;};
    const input=scenario==='mfa'?{...base,issuer:{...base.issuer,authTime:NOW-299}}:base;
    await assert.rejects(f.adapter.reserve(input),denial);
    assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupProvenance/')).length,0);
    assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupEmailClaims/')).length,0);
    assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupUidClaims/')).length,0);
    assert.equal([...db.docs.keys()].filter(x=>x.startsWith('staffSetupAudit/')).length,0);
  }
});

test('source remains local create-only and has no Auth or query surface',()=>{
  const source=require('fs').readFileSync(require.resolve(
    '../functions-account-admin/new-staff-reservation-firestore-adapter.js'),'utf8');
  for(const forbidden of ['firebase-admin','createUser','getUser','getUserByEmail',
    'tx.update(','tx.delete(','.where(','.listDocuments('])assert.equal(source.includes(forbidden),false);
});
