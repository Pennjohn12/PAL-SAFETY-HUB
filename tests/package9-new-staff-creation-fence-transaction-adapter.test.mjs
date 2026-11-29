import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import crypto from 'node:crypto';
const require=createRequire(import.meta.url);
const policy=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffCreationFenceTransactionAdapter}=require(
  '../functions-account-admin/new-staff-creation-fence-transaction-adapter.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeDb{
  constructor(){this.docs=new Map();this.revisions=new Map();this.callbacks=0;
    this.beforeCommit=null;this.responseLoss=false;this.failCreate=false;}
  put(path,value){this.docs.set(path,clone(value));this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async get(path){return this.value(path);}
  async runTransaction(callback){
    for(let attempt=0;attempt<4;attempt++){
      this.callbacks++;const reads=new Map(),writes=[];
      const tx={get:async path=>{if(!reads.has(path))reads.set(path,this.revisions.get(path)||0);
        return this.value(path);},
      update:(path,value)=>writes.push(['update',path,clone(value)]),
      create:(path,value)=>{if(this.failCreate)throw Error('create-failed');
        writes.push(['create',path,clone(value)]);}};
      const result=await callback(tx);
      if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
      if([...reads].some(([path,version])=>(this.revisions.get(path)||0)!==version))continue;
      if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
        throw Error('precondition');
      for(const [,path,value] of writes)this.put(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('response-lost');}
      return result;
    }throw Error('conflict');
  }
}
function fixture(){
  const db=new FakeDb();let now=NOW,auth={uid:'admin-1',email:'admin@example.com',
    disabled:false,emailVerified:true};
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-90};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=policy.reserveCreation({issuer:{...issuer,ageSeconds:90},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const paths={record:`staffSetupProvenance/${reserved.operationId}`,
    issuer:'users/admin-1',audit:`staffSetupAudit/${reserved.operationId}_2`};
  db.put(paths.record,reserved);db.put(paths.issuer,{uid:'admin-1',email:'admin@example.com',
    role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  let authCalls=0;
  const adapter=createNewStaffCreationFenceTransactionAdapter({db,
    getIssuerAuth:async()=>{authCalls++;return clone(auth);},nowSeconds:()=>now});
  return {db,adapter,issuer,reserved,paths,get authCalls(){return authCalls;},
    setNow:value=>{now=value;},setAuth:value=>{auth=value;}};
}

test('committed CAS winner receives one consumable execution ticket',async()=>{
  const f=fixture();const acquired=await f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer});
  assert.equal(acquired.decision,'FENCE_CREATION');
  assert.equal(f.db.value(f.paths.record).status,'auth-create-fenced');
  assert.equal(f.db.value(f.paths.audit).transition,'FENCE_CREATION');
  const authorized=await f.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:f.reserved.operationId,issuer:f.issuer});
  assert.equal(authorized.decision,'AUTHORIZE_CREATE_ONCE');
  assert.equal(authorized.targetUid,f.reserved.targetUid);
  await assert.rejects(f.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:f.reserved.operationId,issuer:f.issuer}),denial);
});

test('parallel acquisition has one ticket winner and one observation',async()=>{
  const f=fixture();const results=await Promise.all([
    f.adapter.acquire({operationId:f.reserved.operationId,issuer:f.issuer}),
    f.adapter.acquire({operationId:f.reserved.operationId,issuer:f.issuer})]);
  assert.deepEqual(results.map(x=>x.decision).sort(),['FENCE_CREATION','OBSERVE_ONLY']);
  assert.equal(results.filter(x=>'ticket' in x).length,1);
  assert.ok(f.db.callbacks>=2);
});

test('postcommit response loss yields no ticket and replay only observes',async()=>{
  const f=fixture();f.db.responseLoss=true;
  await assert.rejects(f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer}),denial);
  assert.equal(f.db.value(f.paths.record).status,'auth-create-fenced');
  const replay=await f.adapter.acquire({operationId:f.reserved.operationId,issuer:f.issuer});
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal('ticket' in replay,false);
});

test('callback retry and audit collision never create an extra authorization',async()=>{
  const retry=fixture();retry.db.beforeCommit=async db=>db.put(retry.paths.issuer,
    retry.db.value(retry.paths.issuer));
  const result=await retry.adapter.acquire({operationId:retry.reserved.operationId,
    issuer:retry.issuer});
  assert.equal(result.decision,'FENCE_CREATION');assert.equal(retry.db.callbacks,2);
  const collision=fixture();collision.db.put(collision.paths.audit,{unexpected:true});
  await assert.rejects(collision.adapter.acquire({operationId:collision.reserved.operationId,
    issuer:collision.issuer}),denial);
  assert.equal(collision.db.value(collision.paths.record).status,'auth-create-reserved');
});

test('failed atomic audit creation leaves reservation unfenced',async()=>{
  const f=fixture();f.db.failCreate=true;
  await assert.rejects(f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer}),denial);
  assert.equal(f.db.value(f.paths.record).status,'auth-create-reserved');
  assert.equal(f.db.value(f.paths.audit),null);
});

test('stale or drifting Admin evidence consumes ticket without authorization',async()=>{
  const stale=fixture();stale.setNow(NOW+301);
  await assert.rejects(stale.adapter.acquire({operationId:stale.reserved.operationId,
    issuer:stale.issuer}),denial);
  const drift=fixture();const acquired=await drift.adapter.acquire({
    operationId:drift.reserved.operationId,issuer:drift.issuer});
  drift.setAuth({uid:'admin-1',email:'admin@example.com',disabled:true,emailVerified:true});
  await assert.rejects(drift.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:drift.reserved.operationId,issuer:drift.issuer}),denial);
  drift.setAuth({uid:'admin-1',email:'admin@example.com',disabled:false,emailVerified:true});
  await assert.rejects(drift.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:drift.reserved.operationId,issuer:drift.issuer}),denial);
});

test('observer, forged ticket and cross-operation use cannot authorize',async()=>{
  const f=fixture();const winner=await f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer});
  const observer=await f.adapter.acquire({operationId:f.reserved.operationId,issuer:f.issuer});
  assert.equal(observer.decision,'OBSERVE_ONLY');
  await assert.rejects(f.adapter.authorizeCreateOnce({ticket:{},
    operationId:f.reserved.operationId,issuer:f.issuer}),denial);
  await assert.rejects(f.adapter.authorizeCreateOnce({ticket:winner.ticket,
    operationId:'a'.repeat(64),issuer:f.issuer}),denial);
});

test('final authorization rechecks immutable audit and exact target binding',async()=>{
  const auditDrift=fixture();const first=await auditDrift.adapter.acquire({
    operationId:auditDrift.reserved.operationId,issuer:auditDrift.issuer});
  auditDrift.db.put(auditDrift.paths.audit,{unexpected:true});
  await assert.rejects(auditDrift.adapter.authorizeCreateOnce({ticket:first.ticket,
    operationId:auditDrift.reserved.operationId,issuer:auditDrift.issuer}),denial);
  const targetDrift=fixture();const second=await targetDrift.adapter.acquire({
    operationId:targetDrift.reserved.operationId,issuer:targetDrift.issuer});
  targetDrift.db.put(targetDrift.paths.record,{...targetDrift.db.value(targetDrift.paths.record),
    targetUid:`staff_${'a'.repeat(48)}`});
  await assert.rejects(targetDrift.adapter.authorizeCreateOnce({ticket:second.ticket,
    operationId:targetDrift.reserved.operationId,issuer:targetDrift.issuer}),denial);
});

test('issuer email and every committed fence field remain exactly bound',async()=>{
  const issuerDrift=fixture();const first=await issuerDrift.adapter.acquire({
    operationId:issuerDrift.reserved.operationId,issuer:issuerDrift.issuer});
  issuerDrift.db.put(issuerDrift.paths.issuer,{...issuerDrift.db.value(issuerDrift.paths.issuer),
    email:'changed-admin@example.com'});
  issuerDrift.setAuth({uid:'admin-1',email:'changed-admin@example.com',disabled:false,
    emailVerified:true});
  await assert.rejects(issuerDrift.adapter.authorizeCreateOnce({ticket:first.ticket,
    operationId:issuerDrift.reserved.operationId,issuer:issuerDrift.issuer}),denial);

  const recordDrift=fixture();const second=await recordDrift.adapter.acquire({
    operationId:recordDrift.reserved.operationId,issuer:recordDrift.issuer});
  recordDrift.setNow(NOW+2);
  recordDrift.db.put(recordDrift.paths.record,{...recordDrift.db.value(recordDrift.paths.record),
    reservedAt:recordDrift.reserved.reservedAt+1});
  const recordAudit=recordDrift.db.value(recordDrift.paths.audit);
  recordDrift.db.put(recordDrift.paths.audit,{...recordAudit,
    occurredAt:recordAudit.occurredAt+1});
  await assert.rejects(recordDrift.adapter.authorizeCreateOnce({ticket:second.ticket,
    operationId:recordDrift.reserved.operationId,issuer:recordDrift.issuer}),denial);

  const auditTimeDrift=fixture();const third=await auditTimeDrift.adapter.acquire({
    operationId:auditTimeDrift.reserved.operationId,issuer:auditTimeDrift.issuer});
  const prior=auditTimeDrift.db.value(auditTimeDrift.paths.audit);
  auditTimeDrift.db.put(auditTimeDrift.paths.audit,{...prior,occurredAt:prior.occurredAt+1});
  await assert.rejects(auditTimeDrift.adapter.authorizeCreateOnce({ticket:third.ticket,
    operationId:auditTimeDrift.reserved.operationId,issuer:auditTimeDrift.issuer}),denial);
});

test('coherent role and intent-fingerprint drift still violates committed binding',async()=>{
  const f=fixture();const acquired=await f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer});
  const record=f.db.value(f.paths.record);
  const intentFingerprint=crypto.createHash('sha256').update(JSON.stringify([
    policy.VERSION,'intent',record.issuerUid,record.targetEmail,'admin',record.idempotencyKey
  ])).digest('hex');
  f.db.put(f.paths.record,{...record,intendedRole:'admin',intentFingerprint});
  await assert.rejects(f.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:f.reserved.operationId,issuer:f.issuer}),denial);
});
