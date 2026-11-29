import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const {createNewStaffEmailSetupTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-transaction-adapter.js');
const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);
class FakeDb{
  constructor(){this.docs=new Map();this.revisions=new Map();this.beforeCommit=null;
    this.beforeTransaction=null;this.onGet=null;this.getLog=[];
    this.failAfterWrites=0;this.callbacks=0;}
  put(path,value){this.docs.set(path,clone(value));this.revisions.set(path,
    (this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async read(path){this.getLog.push(path);if(this.onGet)await this.onGet(path);return this.value(path);}
  async get(path){return this.read(path);}
  async runTransaction(callback){for(let attempt=0;attempt<5;attempt++){
    this.callbacks++;if(this.beforeTransaction){const hook=this.beforeTransaction;
      this.beforeTransaction=null;await hook();}const reads=new Map(),writes=[];
    const tx={get:async path=>{if(!reads.has(path))reads.set(path,this.revisions.get(path)||0);
        return this.read(path);},create:(path,value)=>writes.push(['create',path,clone(value)]),
      update:(path,value)=>writes.push(['update',path,clone(value)])};
    const result=await callback(tx);
    if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
    if([...reads].some(([path,rev])=>(this.revisions.get(path)||0)!==rev))continue;
    if(this.failAfterWrites&&writes.length>=this.failAfterWrites)throw Error('commit failure');
    if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
      throw Error('precondition');
    for(const [,path,value] of writes)this.put(path,value);return result;
  }throw Error('conflict');}
}
function fixture(){
  const db=new FakeDb();let now=NOW;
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
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt,currentAuth,now:NOW});
  const origin=confirmed.nextRecord,audit3=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  db.put(`staffSetupProvenance/${origin.operationId}`,origin);
  db.put(`staffSetupAudit/${origin.operationId}_3`,audit3);
  db.put(`users/${origin.targetUid}`,profile);
  db.put('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const issuerAuth={uid:'admin-1',email:'admin@example.com',createdAt:(NOW-10_000)*1000,
    disabled:false,emailVerified:true,
    enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]};
  const targetAuth=clone(currentAuth);let issuerCalls=0,targetCalls=0;
  const waits={issuer:null,target:null};
  const adapter=createNewStaffEmailSetupTransactionAdapter({db,
    getIssuerAuth:async()=>{issuerCalls++;if(waits.issuer)await waits.issuer;return issuerAuth;},
    getTargetAuth:async()=>{targetCalls++;if(waits.target)await waits.target;return targetAuth;},
    nowSeconds:()=>now});
  const input={operationId:origin.operationId,issuer,createReceipt,
    invitationSecret:'S'.repeat(43)};
  return {db,adapter,input,origin,issuerAuth,targetAuth,setNow:value=>{now=value;},
    wait:(name,promise)=>{waits[name]=promise;},
    calls:()=>({issuer:issuerCalls,target:targetCalls})};
}

test('atomically creates deterministic origin claim, setup and immutable audit',async()=>{
  const f=fixture(),result=await f.adapter.reserve(f.input);
  assert.equal(result.decision,'RESERVE_EMAIL_SETUP');
  const claim=f.db.value(`staffSetupEmailSetupClaims/${f.origin.operationId}`);
  assert.equal(claim.setupId,result.setupId);
  assert.equal(f.db.value(`staffSetupEmailSetups/${result.setupId}`).version,1);
  assert.equal(f.db.value(`staffSetupEmailSetupAudit/${result.setupId}_1`).transition,
    'RESERVE_EMAIL_SETUP');
  assert.equal(JSON.stringify([...f.db.docs.values()]).includes(f.input.invitationSecret),false);
});

test('exact replay observes immutable audit and competing secret cannot make second claim',async()=>{
  const f=fixture(),first=await f.adapter.reserve(f.input);
  assert.equal((await f.adapter.reserve(f.input)).decision,'OBSERVE_ONLY');
  await assert.rejects(f.adapter.reserve({...f.input,invitationSecret:'T'.repeat(43)}),denial);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupClaims/')).length,1);
  assert.equal(f.db.value(`staffSetupEmailSetupAudit/${first.setupId}_1`).version,1);
});

test('parallel reserve has one writer and one exact observer under conflict retry',async()=>{
  const f=fixture();f.db.beforeCommit=async db=>db.put('users/admin-1',
    db.value('users/admin-1'));
  const values=await Promise.all([f.adapter.reserve(f.input),f.adapter.reserve(f.input)]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['OBSERVE_ONLY','RESERVE_EMAIL_SETUP']);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupClaims/')).length,1);
});

test('fences one activation attempt with version CAS and exact replay',async()=>{
  const f=fixture(),reserved=await f.adapter.reserve(f.input),attempt='b'.repeat(64);
  const first=await f.adapter.fenceActivation({...f.input,activationAttemptId:attempt});
  assert.equal(first.decision,'FENCE_ACTIVATION_ATTEMPT');
  assert.equal(f.db.value(`staffSetupEmailSetups/${reserved.setupId}`).version,2);
  assert.equal((await f.adapter.fenceActivation({...f.input,
    activationAttemptId:attempt})).decision,'OBSERVE_ONLY');
  await assert.rejects(f.adapter.fenceActivation({...f.input,
    activationAttemptId:'c'.repeat(64)}),denial);
});

test('missing or altered immutable audit and malformed claim deny without repair',async()=>{
  for(const mutation of ['audit1','claim']){const f=fixture(),reserved=await f.adapter.reserve(f.input);
    if(mutation==='audit1')f.db.docs.delete(`staffSetupEmailSetupAudit/${reserved.setupId}_1`);
    else f.db.put(`staffSetupEmailSetupClaims/${f.origin.operationId}`,
      {schemaVersion:'bad',operationId:f.origin.operationId,setupId:reserved.setupId,createdAt:NOW});
    await assert.rejects(f.adapter.fenceActivation({...f.input,
      activationAttemptId:'b'.repeat(64)}),denial);
    assert.equal(f.db.value(`staffSetupEmailSetups/${reserved.setupId}`).version,1);}
});

test('commit failure leaves no partial claim, setup or audit',async()=>{
  const f=fixture();f.db.failAfterWrites=2;
  await assert.rejects(f.adapter.reserve(f.input),denial);
  assert.equal([...f.db.docs.keys()].some(path=>path.startsWith('staffSetupEmailSetup')),false);
});

test('final post-read deadline and issuer drift deny with zero activation writes',async()=>{
  const expired=fixture(),reserved=await expired.adapter.reserve(expired.input);
  expired.setNow(NOW+900);
  await assert.rejects(expired.adapter.fenceActivation({...expired.input,
    issuer:{...expired.input.issuer,authTime:NOW+850},activationAttemptId:'b'.repeat(64)}),denial);
  assert.equal(expired.db.value(`staffSetupEmailSetups/${reserved.setupId}`).version,1);
  const drift=fixture(),r=await drift.adapter.reserve(drift.input);
  drift.db.put('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'employee',
    accessLevel:'employee',accountState:'active',disabled:false});
  await assert.rejects(drift.adapter.fenceActivation({...drift.input,
    activationAttemptId:'b'.repeat(64)}),denial);
  assert.equal(drift.db.value(`staffSetupEmailSetups/${r.setupId}`).version,1);
});

test('malformed request and origin identifiers deny before downstream derived reads',async()=>{
  for(const method of ['reserve','fenceActivation']){
    const badIssuer=fixture(),args={...badIssuer.input,
      issuer:{...badIssuer.input.issuer,uid:'../admin'}};
    if(method==='fenceActivation')args.activationAttemptId='b'.repeat(64);
    await assert.rejects(badIssuer.adapter[method](args),denial);
    assert.deepEqual(badIssuer.calls(),{issuer:0,target:0});
    assert.equal(badIssuer.db.getLog.length,0);

    const badOrigin=fixture();badOrigin.db.put(`staffSetupProvenance/${badOrigin.origin.operationId}`,
      {...badOrigin.origin,targetUid:'../target'});
    const originArgs={...badOrigin.input};
    if(method==='fenceActivation')originArgs.activationAttemptId='b'.repeat(64);
    await assert.rejects(badOrigin.adapter[method](originArgs),denial);
    assert.deepEqual(badOrigin.calls(),{issuer:0,target:0});
    assert.deepEqual(badOrigin.db.getLog,[`staffSetupProvenance/${badOrigin.origin.operationId}`]);
  }
});

test('request and provider evidence are snapshotted across awaited work',async()=>{
  for(const method of ['reserve','fenceActivation']){
    const f=fixture();if(method==='fenceActivation')await f.adapter.reserve(f.input);
    const args={...f.input,issuer:{...f.input.issuer},createReceipt:{...f.input.createReceipt}};
    f.db.onGet=async path=>{if(path===`staffSetupProvenance/${f.origin.operationId}`){
      args.issuer.uid='../changed';args.createReceipt.uid='../changed';f.db.onGet=null;}};
    f.db.beforeTransaction=async()=>{f.issuerAuth.uid='../changed';
      f.targetAuth.enrolledFactors.push({factorId:'phone'});};
    if(method==='fenceActivation')args.activationAttemptId='b'.repeat(64);
    const result=await f.adapter[method](args);
    assert.equal(result.decision,method==='reserve'?'RESERVE_EMAIL_SETUP':'FENCE_ACTIVATION_ATTEMPT');
  }
});

test('each provider result is snapshotted before the other provider finishes',async()=>{
  for(const method of ['reserve','fenceActivation'])for(const delayed of ['issuer','target']){
    const f=fixture();if(method==='fenceActivation')await f.adapter.reserve(f.input);
    let release;const gate=new Promise(resolve=>{release=resolve;});f.wait(delayed,gate);
    const args={...f.input};if(method==='fenceActivation')args.activationAttemptId='b'.repeat(64);
    const pending=f.adapter[method](args);
    await new Promise(resolve=>setImmediate(resolve));
    if(delayed==='target')f.issuerAuth.uid='../changed-after-return';
    else f.targetAuth.enrolledFactors.push({factorId:'phone'});
    release();
    const result=await pending;
    assert.equal(result.decision,method==='reserve'?'RESERVE_EMAIL_SETUP':'FENCE_ACTIVATION_ATTEMPT');
  }
});

test('reserve replay validates version-aware activation audit completeness',async()=>{
  for(const mutation of ['missing','corrupt']){
    const f=fixture(),reserved=await f.adapter.reserve(f.input);
    await f.adapter.fenceActivation({...f.input,activationAttemptId:'b'.repeat(64)});
    const path=`staffSetupEmailSetupAudit/${reserved.setupId}_2`;
    if(mutation==='missing')f.db.docs.delete(path);
    else f.db.put(path,{...f.db.value(path),transition:'ALTERED'});
    await assert.rejects(f.adapter.reserve(f.input),denial);
  }
  const v1=fixture(),reserved=await v1.adapter.reserve(v1.input);
  v1.db.put(`staffSetupEmailSetupAudit/${reserved.setupId}_2`,{
    schemaVersion:'P9_EMAIL_SETUP_ACTIVATION_V1',eventId:`${reserved.setupId}_2`,
    setupId:reserved.setupId,operationId:v1.origin.operationId,actorUid:'admin-1',
    transition:'FENCE_ACTIVATION_ATTEMPT',occurredAt:NOW,version:2});
  await assert.rejects(v1.adapter.reserve(v1.input),denial);
});

test('clock advanced during final transaction read denies reserve replay and activation fence',async()=>{
  const activation=fixture(),reserved=await activation.adapter.reserve(activation.input);
  activation.db.onGet=async path=>{if(path===`staffSetupEmailSetupAudit/${reserved.setupId}_2`)
    activation.setNow(NOW+901);};
  await assert.rejects(activation.adapter.fenceActivation({...activation.input,
    activationAttemptId:'b'.repeat(64)}),denial);
  assert.equal(activation.db.value(`staffSetupEmailSetups/${reserved.setupId}`).version,1);

  const replay=fixture(),r=await replay.adapter.reserve(replay.input);
  await replay.adapter.fenceActivation({...replay.input,activationAttemptId:'b'.repeat(64)});
  replay.db.onGet=async path=>{if(path===`staffSetupEmailSetupAudit/${r.setupId}_2`)
    replay.setNow(NOW+901);};
  await assert.rejects(replay.adapter.reserve(replay.input),denial);
});
