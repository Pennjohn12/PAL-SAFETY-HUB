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

const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeDb{
  constructor(){this.docs=new Map();this.revisions=new Map();this.beforeCommit=null;
    this.beforeTransaction=null;this.onGet=null;this.getLog=[];this.callbacks=0;
    this.loseAfterCommitOnce=false;}
  put(path,value){this.docs.set(path,clone(value));
    this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  remove(path){this.docs.delete(path);this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async read(path){this.getLog.push(path);if(this.onGet)await this.onGet(path);
    return this.value(path);}
  async get(path){return this.read(path);}
  async runTransaction(callback){for(let attempt=0;attempt<5;attempt++){
    this.callbacks++;if(this.beforeTransaction){const hook=this.beforeTransaction;
      this.beforeTransaction=null;await hook();}
    const reads=new Map(),writes=[];
    const tx={get:async path=>{if(!reads.has(path))reads.set(path,this.revisions.get(path)||0);
        return this.read(path);},create:(path,value)=>writes.push([path,clone(value)])};
    const result=await callback(tx);
    if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
    if([...reads].some(([path,revision])=>(this.revisions.get(path)||0)!==revision))continue;
    if(writes.some(([path])=>this.docs.has(path)))throw Error('create precondition');
    for(const [path,value] of writes)this.put(path,value);
    if(this.loseAfterCommitOnce){this.loseAfterCommitOnce=false;throw Error('lost response');}
    return result;
  }throw Error('transaction conflict');}
}

function fixture(){
  const db=new FakeDb();let now=NOW+2,targetCalls=0;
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
  const setupReservation=setupPolicy.reserveEmailSetup({origin,createReceipt,
    currentAuth:disabledAuth,audit3:originAudit,profile,issuer,issuerCurrent,
    invitationSecret,now:NOW});
  const setupFence=setupPolicy.fenceActivationAttempt({origin,createReceipt,
    currentAuth:disabledAuth,audit3:originAudit,profile,issuer,issuerCurrent,
    invitationSecret,setup:setupReservation.nextRecord,activationAttemptId:'b'.repeat(64),
    now:NOW+1});
  const setup=setupFence.nextRecord,activationAudit=setupFence.event;
  const claim={schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',operationId:origin.operationId,
    setupId:setup.setupId,createdAt:setup.createdAt};
  db.put(`staffSetupProvenance/${origin.operationId}`,origin);
  db.put(`staffSetupAudit/${origin.operationId}_3`,originAudit);
  db.put(`users/${origin.targetUid}`,profile);
  db.put(`staffSetupEmailSetupClaims/${origin.operationId}`,claim);
  db.put(`staffSetupEmailSetups/${setup.setupId}`,setup);
  db.put(`staffSetupEmailSetupAudit/${setup.setupId}_1`,setupReservation.event);
  db.put(`staffSetupEmailSetupAudit/${setup.setupId}_2`,activationAudit);
  const currentAuth={...disabledAuth,disabled:false};
  let authGate=null;
  const adapter=createNewStaffEmailSetupActivationOutcomeTransactionAdapter({db,
    getTargetAuth:async()=>{targetCalls++;if(authGate)await authGate;return currentAuth;},
    nowSeconds:()=>now});
  const providerEnableResult={source:'acknowledged-updateUser-disabled-false-result',
    operationId:origin.operationId,setupId:setup.setupId,
    activationAttemptId:setup.activationAttemptId,uid:setup.targetUid,
    email:setup.targetEmail,authCreatedAt:setup.targetAuthCreatedAt,disabled:false};
  const input={operationId:origin.operationId,issuerUid:origin.issuerUid,createReceipt,
    providerEnableResult};
  const outcomeId=outcomePolicy.outcomeIdFor(setup.setupId,setup.activationAttemptId);
  return {db,adapter,input,origin,originAudit,profile,claim,setup,activationAudit,currentAuth,
    providerEnableResult,outcomeId,setNow:value=>{now=value;},
    gateAuth:promise=>{authGate=promise;},targetCalls:()=>targetCalls};
}

test('atomically creates a minimized confirmed outcome and immutable audit only',async()=>{
  const f=fixture(),setupBefore=f.db.value(`staffSetupEmailSetups/${f.setup.setupId}`),
    profileBefore=f.db.value(`users/${f.origin.targetUid}`);
  const result=await f.adapter.decide(f.input);
  assert.equal(result.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(result.setupWindowConfirmed,true);
  assert.equal(f.db.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`).status,
    'enable-acknowledged-setup-window');
  assert.equal(f.db.value(`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`).transition,
    'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.deepEqual(f.db.value(`staffSetupEmailSetups/${f.setup.setupId}`),setupBefore);
  assert.deepEqual(f.db.value(`users/${f.origin.targetUid}`),profileBefore);
});

test('missing provider acknowledgement creates immutable quarantine, never confirmation',async()=>{
  const f=fixture(),result=await f.adapter.decide({...f.input,providerEnableResult:null});
  assert.equal(result.decision,'QUARANTINE_ACTIVATION');
  assert.equal(result.setupWindowConfirmed,false);
  assert.equal(f.db.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`).reason,
    'ENABLE_ACKNOWLEDGEMENT_MISSING');
});

test('exact replay validates stored record and audit and never reasserts confirmation',async()=>{
  const f=fixture();await f.adapter.decide(f.input);
  const replay=await f.adapter.decide(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(replay.setupWindowConfirmed,false);
  f.db.put(`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`,
    {...f.db.value(`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`),reason:'ALTERED'});
  await assert.rejects(f.adapter.decide(f.input),denial);
});

test('concurrent exact decisions have one creator and one observer',async()=>{
  const f=fixture(),values=await Promise.all([f.adapter.decide(f.input),
    f.adapter.decide(f.input)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupOutcomes/')).length,1);
});

test('conflicting confirmation and quarantine evidence cannot rewrite the winner',async()=>{
  const f=fixture(),settled=await Promise.allSettled([
    f.adapter.decide(f.input),f.adapter.decide({...f.input,providerEnableResult:null})]);
  assert.equal(settled.filter(value=>value.status==='fulfilled').length,1);
  assert.equal(settled.filter(value=>value.status==='rejected').length,1);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupOutcomes/')).length,1);
});

test('lost commit response retries only as exact observation',async()=>{
  const f=fixture();f.db.loseAfterCommitOnce=true;
  await assert.rejects(f.adapter.decide(f.input),denial);
  assert.notEqual(f.db.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);
  assert.equal((await f.adapter.decide(f.input)).decision,'OBSERVE_ONLY');
});

test('partial or missing outcome audit denies without repair or overwrite',async()=>{
  for(const missing of ['record','audit']){
    const f=fixture();await f.adapter.decide(f.input);
    f.db.remove(missing==='record'?`staffSetupEmailSetupOutcomes/${f.outcomeId}`
      :`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`);
    await assert.rejects(f.adapter.decide(f.input),denial);
    assert.equal(f.db.value(missing==='record'
      ?`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`
      :`staffSetupEmailSetupOutcomes/${f.outcomeId}`)!==null,true);
  }
});

test('canonical setup is validated before outcome-derived paths are read',async()=>{
  const f=fixture(),path=`staffSetupEmailSetups/${f.setup.setupId}`;
  f.db.put(path,{...f.setup,setupId:'c'.repeat(64)});
  await assert.rejects(f.adapter.decide(f.input),denial);
  assert.equal(f.db.getLog.some(value=>value.startsWith('staffSetupEmailSetupOutcomes/')),false);
  assert.equal(f.db.getLog.some(value=>value.startsWith('staffSetupEmailSetupOutcomeAudit/')),false);
});

test('origin audit and denied profile validate before outcome-derived paths are read',async()=>{
  for(const mutate of [
    f=>f.db.put(`staffSetupAudit/${f.origin.operationId}_3`,
      {...f.originAudit,transition:'ALTERED'}),
    f=>f.db.put(`users/${f.origin.targetUid}`,{...f.profile,disabled:false}),
  ]){
    const f=fixture();mutate(f);
    await assert.rejects(f.adapter.decide(f.input),denial);
    assert.equal(f.db.getLog.some(value=>value.startsWith('staffSetupEmailSetupOutcomes/')),false);
    assert.equal(f.db.getLog.some(value=>value.startsWith(
      'staffSetupEmailSetupOutcomeAudit/')),false);
  }
});

test('final clock after all transaction reads quarantines a crossed deadline',async()=>{
  const f=fixture();
  f.db.onGet=async path=>{if(path===`staffSetupEmailSetupOutcomeAudit/${f.outcomeId}_1`)
    f.setNow(NOW+301);};
  const result=await f.adapter.decide(f.input);
  assert.equal(result.decision,'QUARANTINE_ACTIVATION');
  assert.equal(f.db.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`).reason,
    'ACTIVATION_DEADLINE_EXPIRED');
});

test('request acknowledgement and returned Auth evidence are snapshotted before later awaits',async()=>{
  const f=fixture(),input={...f.input,createReceipt:{...f.input.createReceipt},
    providerEnableResult:{...f.providerEnableResult}};
  f.db.onGet=async path=>{if(path===`staffSetupProvenance/${f.origin.operationId}`){
    input.createReceipt.uid='changed';input.providerEnableResult.uid='changed';f.db.onGet=null;}};
  f.db.beforeTransaction=async()=>{f.currentAuth.uid='changed';};
  const result=await f.adapter.decide(input);
  assert.equal(result.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.equal(f.targetCalls(),1);
});

test('origin profile claim and immutable setup audits drift deny with no outcome',async()=>{
  const mutations=[
    f=>f.db.put(`users/${f.origin.targetUid}`,{...f.profile,disabled:false}),
    f=>f.db.put(`staffSetupEmailSetupClaims/${f.origin.operationId}`,
      {...f.claim,setupId:'c'.repeat(64)}),
    f=>f.db.put(`staffSetupEmailSetupAudit/${f.setup.setupId}_1`,
      {...f.db.value(`staffSetupEmailSetupAudit/${f.setup.setupId}_1`),transition:'ALTERED'}),
    f=>f.db.put(`staffSetupEmailSetupAudit/${f.setup.setupId}_2`,
      {...f.activationAudit,occurredAt:f.activationAudit.occurredAt+1}),
  ];
  for(const mutate of mutations){const f=fixture();mutate(f);
    await assert.rejects(f.adapter.decide(f.input),denial);
    assert.equal(f.db.value(`staffSetupEmailSetupOutcomes/${f.outcomeId}`),null);}
});

test('adapter is unwired and cannot call provider enable link retry update or repair',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','updateUser(','generatePasswordResetLink',
    'sendEmail','sendSms','onCall(','onRequest(','automaticRetry:true','tx.update(','tx.delete('])
    assert.equal(source.includes(forbidden),false);
  assert.match(source,/providerEnableResult=snapshotInjected/);
});
