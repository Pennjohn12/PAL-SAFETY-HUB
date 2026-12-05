import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const possessionPolicy=require(
  '../functions-account-admin/new-staff-email-setup-invitation-possession-policy.js');
const {createNewStaffEmailSetupInvitationPossessionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js');
const {createNewStaffEmailSetupInvitationPossessionFirestoreStore}=require(
  '../functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js');

const NOW=1_800_000_000,SECRET='S'.repeat(43),denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);
class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.paths=[];this.callbacks=0;
    this.beforeCommit=null;this.responseLoss=false;}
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
        writes.push([ref.path,clone(value)]);}};
    const result=await callback(tx);
    if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    if(writes.some(([path])=>this.docs.has(path)))throw Error('precondition');
    for(const [path,value] of writes)this.put(path,value);
    if(this.responseLoss){this.responseLoss=false;throw Error('response loss');}
    return result;
  }throw Error('conflict');}
}

function fixture(){
  const firestore=new FakeFirestore();
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'request_123456789',
    now:NOW}).nextRecord;
  const fenced=provenance.fenceCreation({reservation:reserved,issuer:{...issuer,ageSeconds:60},
    issuerCurrent,now:NOW});
  const receipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.nextRecord.targetUid,email:fenced.nextRecord.targetEmail,authCreatedAt:NOW*1000};
  const targetAuth={uid:receipt.uid,email:receipt.email,createdAt:receipt.authCreatedAt,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:fenced.nextRecord,
    createReceipt:receipt,currentAuth:targetAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt:receipt,
    currentAuth:targetAuth,audit3:originAudit,profile,issuer,issuerCurrent,
    invitationSecret:SECRET,now:NOW});
  const setup=reservation.nextRecord,claim={schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',
    operationId:origin.operationId,setupId:setup.setupId,createdAt:setup.createdAt};
  for(const [path,value] of [
    [`staffSetupProvenance/${origin.operationId}`,origin],
    [`staffSetupAudit/${origin.operationId}_3`,originAudit],
    [`users/${origin.targetUid}`,profile],
    [`staffSetupEmailSetupClaims/${origin.operationId}`,claim],
    [`staffSetupEmailSetups/${setup.setupId}`,setup],
    [`staffSetupEmailSetupAudit/${setup.setupId}_1`,reservation.event],
  ])firestore.put(path,value);
  const store=createNewStaffEmailSetupInvitationPossessionFirestoreStore({firestore});
  const receiptAuthority={readExact:async()=>({decision:'OBSERVE_ONLY',
    operationId:origin.operationId,targetUid:origin.targetUid,receiptHash:'f'.repeat(64),
    createReceipt:receipt})};
  const adapter=createNewStaffEmailSetupInvitationPossessionAdapter({db:store,receiptAuthority,
    getTargetAuth:async()=>clone(targetAuth),nowSeconds:()=>NOW+10});
  const request={operationId:origin.operationId,invitationSecret:SECRET};
  const possessionId=possessionPolicy.possessionIdFor(setup.setupId);
  return {firestore,store,adapter,request,origin,setup,possessionId};
}

test('actual structural store atomically creates the possession and audit pair',async()=>{
  const f=fixture(),result=await f.adapter.consume(f.request);
  assert.equal(result.decision,'CONFIRM_INVITATION_POSSESSION');
  assert.equal(f.firestore.value(`staffSetupEmailSetupPossessions/${f.possessionId}`).version,1);
  assert.equal(f.firestore.value(
    `staffSetupEmailSetupPossessionAudit/${f.possessionId}_1`).version,1);
  const creates=f.firestore.paths.filter(([kind])=>kind==='create');
  assert.deepEqual(creates,[['create',`staffSetupEmailSetupPossessions/${f.possessionId}`],
    ['create',`staffSetupEmailSetupPossessionAudit/${f.possessionId}_1`]]);
  assert.equal(JSON.stringify([...f.firestore.docs.values()]).includes(SECRET),false);
});

test('native callback retry resets binding and exact replay is read-only',async()=>{
  const f=fixture();f.firestore.beforeCommit=async db=>db.put(
    `staffSetupProvenance/${f.origin.operationId}`,
    db.value(`staffSetupProvenance/${f.origin.operationId}`));
  assert.equal((await f.adapter.consume(f.request)).decision,'CONFIRM_INVITATION_POSSESSION');
  assert.equal(f.firestore.callbacks,2);
  const before=f.firestore.paths.length;
  assert.equal((await f.adapter.consume(f.request)).decision,'OBSERVE_ONLY');
  assert.equal(f.firestore.paths.slice(before).some(([kind])=>kind==='create'),false);
});

test('commit response loss preserves pair and later replay does not rewrite',async()=>{
  const f=fixture();f.firestore.responseLoss=true;
  await assert.rejects(f.adapter.consume(f.request),denial);
  assert.ok(f.firestore.value(`staffSetupEmailSetupPossessions/${f.possessionId}`));
  assert.ok(f.firestore.value(`staffSetupEmailSetupPossessionAudit/${f.possessionId}_1`));
  assert.equal((await f.adapter.consume(f.request)).decision,'OBSERVE_ONLY');
});

test('partial durable pair and commit-time collision deny without repair',async()=>{
  for(const kind of ['record','audit']){const f=fixture();
    const record={schemaVersion:possessionPolicy.VERSION,possessionId:f.possessionId,
      setupId:f.setup.setupId,operationId:f.origin.operationId,targetUid:f.origin.targetUid,
      invitationHash:f.setup.invitationHash,consumedAt:NOW+10,version:1,
      status:'invitation-possession-confirmed'};
    if(kind==='record')f.firestore.put(`staffSetupEmailSetupPossessions/${f.possessionId}`,record);
    else f.firestore.put(`staffSetupEmailSetupPossessionAudit/${f.possessionId}_1`,{
      schemaVersion:possessionPolicy.VERSION,eventId:`${f.possessionId}_1`,
      possessionId:f.possessionId,setupId:f.setup.setupId,operationId:f.origin.operationId,
      actorKind:'bearer-invitation',transition:'CONFIRM_INVITATION_POSSESSION',
      occurredAt:NOW+10,version:1});
    await assert.rejects(f.adapter.consume(f.request),denial,kind);}
  const collision=fixture();collision.firestore.beforeCommit=async db=>db.put(
    `staffSetupEmailSetupPossessions/${collision.possessionId}`,{});
  await assert.rejects(collision.adapter.consume(collision.request),denial);
  assert.equal(collision.firestore.value(
    `staffSetupEmailSetupPossessionAudit/${collision.possessionId}_1`),null);
});

test('store rejects wrong order derived path and incomplete writes',async()=>{
  const wrong=fixture();await assert.rejects(wrong.store.runTransaction(async tx=>{
    await tx.get(`staffSetupProvenance/${wrong.origin.operationId}`);
    await tx.get(`users/${wrong.origin.targetUid}`);
  }),denial);
  const partial=fixture();await assert.rejects(partial.store.runTransaction(async tx=>{
    const op=partial.origin.operationId,setup=partial.setup.setupId,id=partial.possessionId;
    await tx.get(`staffSetupProvenance/${op}`);await tx.get(`staffSetupAudit/${op}_3`);
    await tx.get(`users/${partial.origin.targetUid}`);
    await tx.get(`staffSetupEmailSetupClaims/${op}`);
    await tx.get(`staffSetupEmailSetups/${setup}`);
    await tx.get(`staffSetupEmailSetupAudit/${setup}_1`);
    await tx.get(`staffSetupEmailSetupAudit/${setup}_2`);
    await tx.get(`staffSetupEmailSetupPossessions/${id}`);
    await tx.get(`staffSetupEmailSetupPossessionAudit/${id}_1`);
    tx.create(`staffSetupEmailSetupPossessions/${id}`,{
      schemaVersion:possessionPolicy.VERSION,possessionId:id,setupId:setup,operationId:op,
      targetUid:partial.origin.targetUid,invitationHash:partial.setup.invitationHash,
      consumedAt:NOW+10,version:1,status:'invitation-possession-confirmed'});
  }),denial);
});

test('store remains unwired and exposes no update delete query list or SDK surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','update:','delete','where(','listDocuments','onCall(',
    'onRequest('])assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('invitation-possession-firestore-store'),false);
});
