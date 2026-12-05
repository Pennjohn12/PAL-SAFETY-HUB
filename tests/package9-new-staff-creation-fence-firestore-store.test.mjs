import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const policy=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffCreationFenceTransactionAdapter}=require(
  '../functions-account-admin/new-staff-creation-fence-transaction-adapter.js');
const {createNewStaffCreationFenceFirestoreStore}=require(
  '../functions-account-admin/new-staff-creation-fence-firestore-store.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.inTransaction=false;
    this.paths=[];this.responseLoss=false;this.mutateBeforeCommit=null;}
  put(path,value){this.docs.set(path,clone(value));this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  collection(name){return {doc:id=>{const path=`${name}/${id}`;return {path,
    get:async()=>{this.paths.push(['direct-get',path]);return this.snapshot(path);}};}};}
  snapshot(path){const value=this.value(path);return {exists:value!==null,data:()=>clone(value)};}
  async runTransaction(callback){
    for(let attempt=0;attempt<4;attempt++){
      const reads=new Map(),writes=[];this.inTransaction=true;
      const tx={get:async ref=>{this.paths.push(['tx-get',ref.path]);
        if(!reads.has(ref.path))reads.set(ref.path,this.revisions.get(ref.path)||0);
        return this.snapshot(ref.path);},
      update:(ref,value)=>{this.paths.push(['tx-update',ref.path]);
        writes.push(['update',ref.path,clone(value)]);},
      create:(ref,value)=>{this.paths.push(['tx-create',ref.path]);
        writes.push(['create',ref.path,clone(value)]);}};
      let result;try{result=await callback(tx);}finally{this.inTransaction=false;}
      if(this.mutateBeforeCommit){const hook=this.mutateBeforeCommit;
        this.mutateBeforeCommit=null;await hook(this);}
      if([...reads].some(([path,rev])=>(this.revisions.get(path)||0)!==rev))continue;
      if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
        throw Error('precondition');
      for(const [,path,value] of writes)this.put(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('response-loss');}
      return result;
    }throw Error('conflict');
  }
}
function fixture(){
  const firestore=new FakeFirestore();let now=NOW,authCallsInTx=0;
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-90};
  const current={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=policy.reserveCreation({issuer:{...issuer,ageSeconds:90},issuerCurrent:current,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const paths={record:`staffSetupProvenance/${reserved.operationId}`,
    issuer:'users/admin-1',audit:`staffSetupAudit/${reserved.operationId}_2`};
  firestore.put(paths.record,reserved);firestore.put(paths.issuer,{uid:'admin-1',
    email:'admin@example.com',role:'admin',accessLevel:'admin',accountState:'active',
    disabled:false});
  const store=createNewStaffCreationFenceFirestoreStore({firestore});
  const adapter=createNewStaffCreationFenceTransactionAdapter({db:store,
    getIssuerAuth:async()=>{if(firestore.inTransaction)authCallsInTx++;
      return {uid:'admin-1',email:'admin@example.com',disabled:false,emailVerified:true};},
    nowSeconds:()=>now});
  return {firestore,store,adapter,issuer,reserved,paths,
    get authCallsInTx(){return authCallsInTx;},setNow:value=>{now=value;}};
}

test('real structural composition writes exact fence and audit then authorizes once',async()=>{
  const f=fixture();const acquired=await f.adapter.acquire({operationId:f.reserved.operationId,
    issuer:f.issuer});
  assert.equal(acquired.decision,'FENCE_CREATION');
  assert.equal(f.firestore.value(f.paths.record).status,'auth-create-fenced');
  assert.equal(f.firestore.value(f.paths.audit).transition,'FENCE_CREATION');
  const authorized=await f.adapter.authorizeCreateOnce({ticket:acquired.ticket,
    operationId:f.reserved.operationId,issuer:f.issuer});
  assert.equal(authorized.decision,'AUTHORIZE_CREATE_ONCE');
  assert.equal(f.authCallsInTx,0);
  assert.deepEqual(new Set(f.firestore.paths.map(([,path])=>path)),
    new Set([f.paths.record,f.paths.issuer,f.paths.audit]));
});

test('observer has no ticket and response loss cannot be recovered into authorization',async()=>{
  const observed=fixture();const first=await observed.adapter.acquire({
    operationId:observed.reserved.operationId,issuer:observed.issuer});
  assert.ok(first.ticket);const again=await observed.adapter.acquire({
    operationId:observed.reserved.operationId,issuer:observed.issuer});
  assert.equal(again.decision,'OBSERVE_ONLY');assert.equal('ticket' in again,false);
  const lost=fixture();lost.firestore.responseLoss=true;
  await assert.rejects(lost.adapter.acquire({operationId:lost.reserved.operationId,
    issuer:lost.issuer}),denial);
  const replay=await lost.adapter.acquire({operationId:lost.reserved.operationId,
    issuer:lost.issuer});
  assert.equal(replay.decision,'OBSERVE_ONLY');assert.equal('ticket' in replay,false);
});

test('native read conflict retries while Auth remains outside callback',async()=>{
  const f=fixture();f.firestore.mutateBeforeCommit=async db=>db.put(f.paths.issuer,
    db.value(f.paths.issuer));
  const acquired=await f.adapter.acquire({operationId:f.reserved.operationId,issuer:f.issuer});
  assert.equal(acquired.decision,'FENCE_CREATION');assert.equal(f.authCallsInTx,0);
  assert.equal(f.firestore.paths.filter(([kind])=>kind==='tx-update').length,2);
});

test('store rejects alternate paths, write order and partial fence writes',async()=>{
  const f=fixture();
  await assert.rejects(f.store.get(`other/${f.reserved.operationId}`),denial);
  await assert.rejects(f.store.runTransaction(async tx=>{
    await tx.get(f.paths.record);await tx.get('users/different-admin');
  }),denial);
  await assert.rejects(f.store.runTransaction(async tx=>{
    const record=await tx.get(f.paths.record);await tx.get(f.paths.issuer);
    await tx.get(f.paths.audit);tx.update(f.paths.record,{...record,status:'auth-create-fenced',
      version:2});
  }),denial);
  assert.equal(f.firestore.value(f.paths.record).status,'auth-create-reserved');
  assert.equal(f.firestore.value(f.paths.audit),null);
});

test('audit collision and coherent binding drift fail without a new ticket',async()=>{
  const collision=fixture();collision.firestore.put(collision.paths.audit,{unexpected:true});
  await assert.rejects(collision.adapter.acquire({operationId:collision.reserved.operationId,
    issuer:collision.issuer}),denial);
  assert.equal(collision.firestore.value(collision.paths.record).status,'auth-create-reserved');
  const drift=fixture();drift.firestore.put(drift.paths.record,{...drift.reserved,
    issuerUid:'different-admin'});
  await assert.rejects(drift.adapter.acquire({operationId:drift.reserved.operationId,
    issuer:drift.issuer}),denial);
});
