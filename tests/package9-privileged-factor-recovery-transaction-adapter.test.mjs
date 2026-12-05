import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import {consumerComposer} from './package9-recovery-event-consumer-fixture.mjs';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryMechanism}=require('../functions/privileged-factor-recovery-mechanism');
const {createPrivilegedFactorRecoveryTransactionAdapter,PROOF_SCHEMA}=
  require('../functions/privileged-factor-recovery-transaction-adapter');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');
const {derivePrivilegedFactorRecoverySecurityEventId}=require('../functions/privileged-factor-recovery-security-event');
const {createPrivilegedFactorRecoveryEventConsumer}=
  require('../functions/privileged-factor-recovery-event-consumer');
const clone=value=>value===undefined?undefined:structuredClone(value);
const before=[{uid:'old-factor',factorId:'totp'}];
const now=2_000_000_000,proofId='SERVER_PROOF_RECORD_123456';
const operationId=derivePrivilegedFactorOperationId({subjectUid:'admin-target',subjectRole:'admin',
  subjectAccessLevel:'admin',action:'lost-factor-recovery',oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors:before,idempotencyKey:'RECOVERY_REQUEST_123456'});

class FakeDb{
  constructor(seed){this.rows=new Map(Object.entries(seed).map(([k,v])=>[k,clone(v)]));this.queue=Promise.resolve();
    this.transactionCalls=0;this.beforeTransaction=null;}
  collection(name){return{doc:id=>({path:`${name}/${id}`,get:async()=>({
    exists:this.rows.has(`${name}/${id}`),data:()=>clone(this.rows.get(`${name}/${id}`))})})};}
  async runTransaction(callback){this.transactionCalls+=1;const call=this.transactionCalls;const run=this.queue.then(async()=>{
    if(this.beforeTransaction)this.beforeTransaction(call,this.rows);
    const work=new Map([...this.rows].map(([k,v])=>[k,clone(v)]));
    const tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),
      create:(ref,v)=>{if(work.has(ref.path))throw Error('collision');work.set(ref.path,clone(v));},
      update:(ref,v)=>{if(!work.has(ref.path))throw Error('missing');work.set(ref.path,{...work.get(ref.path),...clone(v)});}};
    const result=await callback(tx);this.rows=work;return result;});this.queue=run.catch(()=>{});return run;}
}
function op(action='lost-factor-recovery'){
  return{policyVersion:POLICY_VERSION,operationId,requestFingerprint:operationId,idempotencyKey:'RECOVERY_REQUEST_123456',
    subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',action,status:'pending',version:1,
    oldFactorUid:'old-factor',newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors:before,
    approverUids:['admin-1','admin-2'],createdBy:'admin-1',createdAt:now-100,expiresAt:now+800,
    attempts:1,maxAttempts:5,revokeRequired:true,result:null};
}
function seed(action='lost-factor-recovery'){
  const operation=op(action), rows={};
  rows[`privilegedFactorOperations/${operationId}`]={schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation,
    stage:'mechanism-required',confirmedFactors:before,claimedAttempts:0};
  rows[`privilegedFactorPrepareAudit/${operationId}`]={policyVersion:POLICY_VERSION,operationId,
    requestFingerprint:operationId,subjectUid:'admin-target',subjectRole:'admin',action,createdBy:'admin-1',
    approverUids:['admin-1','admin-2'],createdAt:now-100};
  rows['users/admin-target']={uid:'admin-target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',
    disabled:true,factorOperationLock:{operationId,version:1}};
  for(const id of ['admin-1','admin-2']){
    rows[`users/${id}`]={uid:id,email:`${id}@example.invalid`,role:'admin',accessLevel:'admin',accountState:'active',disabled:false};
    rows[`privilegedFactorApprovals/${operationId}_${id}`]={operationId,requestFingerprint:operationId,
      subjectUid:'admin-target',action,adminUid:id,approvedAt:now-20,authTime:now-30,
      factorUid:`${id}-factor`,factorId:'totp'};
  }
  rows[`privilegedFactorRecoveryProofs/${proofId}`]={schemaVersion:PROOF_SCHEMA,proofId,
    kind:action==='lost-factor-recovery'?'recovery-code':'offline-identity',operationId,
    requestFingerprint:operationId,subjectUid:'admin-target',verifiedAt:now-10,expiresAt:now+100,
    verifierUid:action==='lost-factor-recovery'?'pal-recovery-code-v1':'office-verifier',state:'available',
    consumedAt:null,consumedByOperationId:null};
  rows[`privilegedFactorRecoveryProofIssuance/${operationId}`]={schemaVersion:'P9_RECOVERY_PROOF_ISSUANCE_V1',
    operationId,requestFingerprint:operationId,subjectUid:'admin-target',action,
    kind:action==='lost-factor-recovery'?'recovery-code':'offline-identity',
    verifierUid:action==='lost-factor-recovery'?'pal-recovery-code-v1':'office-verifier',proofId,
    verifiedAt:now-10,expiresAt:now+100};
  return rows;
}
function setup(options={}){
  const db=new FakeDb(seed(options.action));
  let current=now;
  const users=new Map([['admin-target',{uid:'admin-target',disabled:false,emailVerified:true,multiFactor:{enrolledFactors:clone(before)}}]]);
  for(const id of ['admin-1','admin-2'])users.set(id,{uid:id,disabled:false,emailVerified:true,
    email:`${id}@example.invalid`,
    tokensValidAfterTime:new Date((now-3600)*1000).toISOString(),
    multiFactor:{enrolledFactors:[{uid:`${id}-factor`,factorId:'totp'}]}});
  const calls=[];let failClear=options.failClear===true;
  const authApi={getUser:async id=>{calls.push(['read',id]);return clone(users.get(id));},
    updateUser:async(id,value)=>{calls.push(['clear',id,value]);if(failClear){failClear=false;throw Error('private');}
      users.get(id).multiFactor.enrolledFactors=[];},revokeRefreshTokens:async id=>calls.push(['revoke',id])};
  const adapter=createPrivilegedFactorRecoveryTransactionAdapter({db,authApi,now:()=>current});
  const verified={proofId,kind:options.action==='emergency-recovery'?'offline-identity':'recovery-code',operationId,
    requestFingerprint:operationId,subjectUid:'admin-target',verifiedAt:now-10,expiresAt:now+100,
    verifierUid:options.action==='emergency-recovery'?'office-verifier':'pal-recovery-code-v1'};
  const proofVerifier={verify:async()=>{calls.push(['verify']);return verified;}};
  const mechanism=createPrivilegedFactorRecoveryMechanism({adapter,proofVerifier,authApi,now:()=>current});
  const request={operationId,subjectUid:'admin-target',action:options.action||'lost-factor-recovery'};
  return{db,users,calls,authApi,adapter,mechanism,request,setNow:value=>{current=value;}};
}
const denied=error=>error?.code==='permission-denied';
function audit(context){return{schemaVersion:'P9_FACTOR_RECOVERY_MECHANISM_V1',operationId,
  requestFingerprint:operationId,idempotencyKey:'RECOVERY_REQUEST_123456',subjectUid:'admin-target',
  action:context.action,approverUids:['admin-1','admin-2'],proofKind:'recovery-code',proofId,
  verifierUid:'pal-recovery-code-v1',verifiedAt:now-10,proofExpiresAt:now+100};}

test('concrete adapter atomically consumes a global proof and confirms the denied reset',async()=>{
  const env=setup();
  assert.deepEqual(await env.mechanism.execute({request:env.request,proof:{opaque:true}}),
    {status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false});
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'consumed');
  assert.equal(env.db.rows.get(`privilegedFactorOperations/${operationId}`).stage,'factor-reset-confirmed');
  assert.ok(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`));
  assert.ok(env.db.rows.has(`privilegedFactorRecoveryAudit/${operationId}`));
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).status,'complete');
  const startId=derivePrivilegedFactorRecoverySecurityEventId({eventType:'RECOVERY_STARTED',operationId}),
    completeId=derivePrivilegedFactorRecoverySecurityEventId({eventType:'RECOVERY_RESET_CONFIRMED',operationId});
  assert.equal(env.db.rows.get(`privilegedFactorRecoverySecurityEvents/${startId}`).createdAt,now);
  assert.equal(env.db.rows.get(`privilegedFactorRecoverySecurityEvents/${completeId}`).createdAt,now);
  assert.equal([...env.db.rows.keys()].filter(key=>key.startsWith('privilegedFactorRecoverySecurityEvents/')).length,2);
  const serializedEvents=JSON.stringify([env.db.rows.get(`privilegedFactorRecoverySecurityEvents/${startId}`),
    env.db.rows.get(`privilegedFactorRecoverySecurityEvents/${completeId}`)]);
  for(const secret of [proofId,'pal-recovery-code-v1','old-factor','new-factor'])assert.equal(serializedEvents.includes(secret),false);
  assert.equal(env.users.get('admin-target').multiFactor.enrolledFactors.length,0);
});

test('real start and completion event commits feed local K without mutating producer state',async()=>{
  const env=setup(),{composer}=consumerComposer({subjectState:'factor-recovery-complete'}),
    consumer=createPrivilegedFactorRecoveryEventConsumer({db:env.db,composer});
  for(const input of [null,{}, {eventId:'X'.repeat(64)},
    {eventId:'a'.repeat(64),subjectUid:'admin-target'}])
    await assert.rejects(consumer.consume(input),error=>error?.code==='permission-denied'
      &&error.message==='Privileged factor recovery event consumption denied.');
  assert.deepEqual(await env.mechanism.execute({request:env.request,proof:{opaque:true}}),
    {status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false});
  const ids=['RECOVERY_STARTED','RECOVERY_RESET_CONFIRMED'].map(eventType=>
    derivePrivilegedFactorRecoverySecurityEventId({eventType,operationId}));
  const producerPaths=[`privilegedFactorOperations/${operationId}`,`privilegedFactorRecoveryClaims/${operationId}`,
    `privilegedFactorRecoveryResumeJobs/${operationId}`,`privilegedFactorRecoveryProofs/${proofId}`];
  const producerState=JSON.stringify(producerPaths.map(path=>env.db.rows.get(path)));
  for(const eventId of ids){
    assert.deepEqual(await consumer.consume({eventId}),{status:'CREATED',eventId});
    assert.deepEqual(await consumer.consume({eventId}),{status:'EXISTS',eventId});
  }
  assert.equal(JSON.stringify(producerPaths.map(path=>env.db.rows.get(path))),producerState);
  const firstPath=`privilegedFactorRecoverySecurityEvents/${ids[0]}`;
  const first=env.db.rows.get(firstPath),before=JSON.stringify([...env.db.rows]);
  env.db.rows.set(firstPath,{...first,eventId:'f'.repeat(64)});
  await assert.rejects(consumer.consume({eventId:ids[0]}),error=>error?.code==='permission-denied'
    &&error.message==='Privileged factor recovery event consumption denied.');
  env.db.rows.set(firstPath,first);
  assert.equal(JSON.stringify([...env.db.rows]),before);
  const manifestPath=`privilegedFactorRecoveryPendingEnvelopeManifests/${ids[1]}`;
  const manifest=env.db.rows.get(manifestPath);
  env.db.rows.delete(manifestPath);
  const partial=JSON.stringify([...env.db.rows]);
  await assert.rejects(consumer.consume({eventId:ids[1]}),error=>error?.code==='permission-denied');
  assert.equal(JSON.stringify([...env.db.rows]),partial);
  env.db.rows.set(manifestPath,manifest);
  const envelopePath=`privilegedFactorRecoveryPendingDeliveryEnvelopes/${manifest.envelopeIds[0]}`,
    envelope=env.db.rows.get(envelopePath);
  env.db.rows.delete(envelopePath);
  const missingEnvelope=JSON.stringify([...env.db.rows]);
  await assert.rejects(consumer.consume({eventId:ids[1]}),error=>error?.code==='permission-denied');
  assert.equal(JSON.stringify([...env.db.rows]),missingEnvelope);
  env.db.rows.set(envelopePath,envelope);
});

test('consumed and completed replay requires exact immutable named security events',async()=>{
  for(const mode of ['missing-start','corrupt-start','missing-complete','corrupt-complete']){const env=setup();
    await env.mechanism.execute({request:env.request,proof:{}});const startId=derivePrivilegedFactorRecoverySecurityEventId(
      {eventType:'RECOVERY_STARTED',operationId}),completeId=derivePrivilegedFactorRecoverySecurityEventId(
      {eventType:'RECOVERY_RESET_CONFIRMED',operationId}),start=`privilegedFactorRecoverySecurityEvents/${startId}`,
      complete=`privilegedFactorRecoverySecurityEvents/${completeId}`;
    if(mode==='missing-start')env.db.rows.delete(start);if(mode==='corrupt-start')env.db.rows.get(start).createdAt++;
    if(mode==='missing-complete')env.db.rows.delete(complete);if(mode==='corrupt-complete')env.db.rows.get(complete).extra=true;
    env.calls.length=0;await assert.rejects(env.mechanism.execute({request:env.request,proof:null}),denied);
    assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);}
});

test('deterministic event collision aborts proof claim and all companion writes',async()=>{
  const env=setup(),id=derivePrivilegedFactorRecoverySecurityEventId({eventType:'RECOVERY_STARTED',operationId});
  env.db.rows.set(`privilegedFactorRecoverySecurityEvents/${id}`,{occupied:true});
  await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
  assert.equal(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`),false);
  assert.equal(env.db.rows.has(`privilegedFactorRecoveryResumeJobs/${operationId}`),false);
});

test('lease acquisition validation and stage advance transaction-fresh check the start event',async()=>{
  for(const phase of ['acquire','validate','advance']){const env=setup(),ctx=await env.adapter.prepare(env.request);
    assert.equal(await env.adapter.claimProof(ctx,ctx.proofClaim,audit(ctx)),true);const eventId=
      derivePrivilegedFactorRecoverySecurityEventId({eventType:'RECOVERY_STARTED',operationId}),eventKey=
      `privilegedFactorRecoverySecurityEvents/${eventId}`;let leaseId=null;
    if(phase!=='acquire')leaseId=await env.adapter.acquireExecutionLease(ctx);
    if(phase==='acquire')env.db.rows.delete(eventKey);else env.db.rows.get(eventKey).createdAt++;
    env.calls.length=0;
    if(phase==='acquire')assert.equal(await env.adapter.acquireExecutionLease(ctx),null);
    if(phase==='validate')await assert.rejects(env.adapter.validateExecutionLease(ctx,leaseId),denied);
    if(phase==='advance')await assert.rejects(env.adapter.advanceExecutionStage(ctx,leaseId,'claimed','pre-revoke'),denied);
    const job=env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`);assert.equal(job.executionStage,'claimed');
    assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);}
});

test('post-claim failure retries from persisted evidence without verifier or second clear',async()=>{
  const env=setup({failClear:true});
  await assert.rejects(env.mechanism.execute({request:env.request,proof:{opaque:true}}),denied);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'consumed');
  const leaseId=env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).leaseId;
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).status,'leased');
  env.calls.length=0;
  assert.deepEqual(await env.mechanism.execute({request:{...env.request,leaseId},proof:null}),
    {status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:true});
  assert.equal(env.calls.some(value=>value[0]==='verify'),false);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).status,'complete');
});

test('transaction-fresh Admin approval or Auth drift denies consumed replay before subject mutation',async()=>{
  const env=setup({failClear:true});
  await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
  env.db.rows.get('users/admin-1').disabled=true;
  env.calls.length=0;
  await assert.rejects(env.mechanism.execute({request:env.request,proof:null}),denied);
  assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);
});

test('one proof cannot be rebound to a changed operation and all private failures are redacted',async()=>{
  const env=setup();
  env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).operationId='b'.repeat(64);
  await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
});

test('a late stale available claim loses after one atomic winner commits claim plus audit',async()=>{
  const env=setup(), left=await env.adapter.prepare(env.request), right=await env.adapter.prepare(env.request);
  assert.equal(await env.adapter.claimProof(left,left.proofClaim,audit(left)),true);
  assert.equal(await env.adapter.claimProof(right,right.proofClaim,audit(right)),false);
  assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'consumed');
  assert.ok(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`));
  assert.ok(env.db.rows.has(`privilegedFactorRecoveryAudit/${operationId}`));
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).status,'pending');
});

test('simultaneous claim transactions produce exactly one winner and one immutable evidence set',async()=>{
  const env=setup(),left=await env.adapter.prepare(env.request),right=await env.adapter.prepare(env.request);
  const results=await Promise.all([env.adapter.claimProof(left,left.proofClaim,audit(left)),
    env.adapter.claimProof(right,right.proofClaim,audit(right))]);
  assert.deepEqual(results.sort(),[false,true]);
  assert.equal([...env.db.rows.keys()].filter(key=>key===`privilegedFactorRecoveryClaims/${operationId}`).length,1);
  assert.equal([...env.db.rows.keys()].filter(key=>key===`privilegedFactorRecoveryAudit/${operationId}`).length,1);
  assert.equal([...env.db.rows.keys()].filter(key=>key===`privilegedFactorRecoveryResumeJobs/${operationId}`).length,1);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'consumed');
});

test('initial continuation and worker lease race permits one Auth executor and only its lease completes',async()=>{
  const env=setup(),context=await env.adapter.prepare(env.request);
  assert.equal(await env.adapter.claimProof(context,context.proofClaim,audit(context)),true);
  const leaseId=await env.adapter.acquireExecutionLease(context);assert.match(leaseId,/^[A-Za-z0-9_-]{22}$/);
  const leased=await env.adapter.prepare({...env.request,leaseId});
  assert.equal(await env.adapter.confirmFactorReset(leased,audit(leased),'AgICAgICAgICAgICAgICAg'),false);
  env.calls.length=0;
  assert.deepEqual(await env.mechanism.execute({request:env.request,proof:null}),
    {status:'RECOVERY_QUEUED',duplicate:true});
  assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);
  assert.deepEqual(await env.mechanism.execute({request:{...env.request,leaseId},proof:null}),
    {status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:true});
  assert.equal(env.calls.filter(value=>value[0]==='clear').length,1);
  assert.equal(env.calls.filter(value=>value[0]==='revoke').length,2);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).status,'complete');
});

test('expired execution is fenced at read revoke and clear boundaries without a second Auth writer',async()=>{
  const begin=async()=>{const env=setup(),ctx=await env.adapter.prepare(env.request);
    assert.equal(await env.adapter.claimProof(ctx,ctx.proofClaim,audit(ctx)),true);
    const lease=await env.adapter.acquireExecutionLease(ctx);assert.equal(await env.adapter.validateExecutionLease(ctx,lease),true);
    return{env,ctx,lease};};
  const read=await begin();read.env.setNow(now+61);const successor=await read.env.adapter.acquireExecutionLease(read.ctx);
  assert.match(successor,/^[A-Za-z0-9_-]{22}$/);assert.equal(await read.env.adapter.validateExecutionLease(read.ctx,read.lease),false);

  const revoke=await begin();assert.equal(await revoke.env.adapter.advanceExecutionStage(revoke.ctx,revoke.lease,'claimed','pre-revoke'),true);
  await revoke.env.authApi.revokeRefreshTokens('admin-target');revoke.env.setNow(now+61);
  assert.equal(await revoke.env.adapter.acquireExecutionLease(revoke.ctx),null);
  assert.equal(await revoke.env.adapter.validateExecutionLease(revoke.ctx,revoke.lease),false);
  assert.equal(revoke.env.calls.filter(value=>value[0]==='revoke').length,1);
  assert.equal(revoke.env.calls.filter(value=>value[0]==='clear').length,0);

  const clear=await begin();assert.equal(await clear.env.adapter.advanceExecutionStage(clear.ctx,clear.lease,'claimed','pre-revoke'),true);
  assert.equal(await clear.env.adapter.advanceExecutionStage(clear.ctx,clear.lease,'pre-revoke','clear'),true);
  await clear.env.authApi.updateUser('admin-target',{multiFactor:null});clear.env.setNow(now+61);
  assert.equal(await clear.env.adapter.acquireExecutionLease(clear.ctx),null);
  assert.equal(await clear.env.adapter.validateExecutionLease(clear.ctx,clear.lease),false);
  assert.equal(clear.env.calls.filter(value=>value[0]==='clear').length,1);
  assert.equal(clear.env.calls.filter(value=>value[0]==='revoke').length,0);
  assert.equal(clear.env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`).executionStage,'clear');
});

test('adapter rejects impossible persisted job status stage and attempt combinations before authority',async()=>{
  const active=Buffer.alloc(16,5).toString('base64url'),cases=[
    {executionStage:'pre-revoke'},{executionStage:'clear'},{executionStage:'post-revoke'},{executionStage:'verify'},
    {attempts:1},{updatedAt:now+1},
    {status:'leased',executionStage:'complete',attempts:1,leaseId:active,leaseExpiresAt:now+60,updatedAt:now},
    {status:'leased',attempts:0,leaseId:active,leaseExpiresAt:now+60,updatedAt:now},
    {status:'complete',executionStage:'claimed',attempts:1,updatedAt:now,completedAt:now},
    {status:'complete',executionStage:'complete',attempts:0,updatedAt:now,completedAt:now}
  ];
  for(const overrides of cases){const env=setup(),ctx=await env.adapter.prepare(env.request);
    assert.equal(await env.adapter.claimProof(ctx,ctx.proofClaim,audit(ctx)),true);
    Object.assign(env.db.rows.get(`privilegedFactorRecoveryResumeJobs/${operationId}`),overrides);env.calls.length=0;
    await assert.rejects(env.adapter.acquireExecutionLease(ctx),denied);
    assert.equal(env.calls.some(value=>value[0]==='clear'||value[0]==='revoke'),false);}
});

test('claim rejects invalid proof chronology and recovery-code verifier before any write',async()=>{
  const mutations=[
    row=>{row.verifiedAt=now-101;},
    row=>{row.verifierUid='different-provider';}
  ];
  for(const mutate of mutations){
    const env=setup(),row=env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`);mutate(row);
    const context=await env.adapter.prepare(env.request);
    const auditValue={...audit(context),verifiedAt:row.verifiedAt,verifierUid:row.verifierUid};
    await assert.rejects(env.adapter.claimProof(context,context.proofClaim,auditValue),denied);
    assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
    assert.equal(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`),false);
    assert.equal(env.db.rows.has(`privilegedFactorRecoveryAudit/${operationId}`),false);
  }
});

test('prepare audit creator and every consumed proof projection remain immutable',async()=>{
  const creator=setup();creator.db.rows.get(`privilegedFactorPrepareAudit/${operationId}`).createdBy='admin-2';
  await assert.rejects(creator.adapter.prepare(creator.request),denied);
  for(const [field,value] of [['verifierUid','different-verifier'],['verifiedAt',now-9],
    ['expiresAt',now+99],['consumedAt',now+1]]){
    const env=setup();await env.mechanism.execute({request:env.request,proof:{}});
    env.db.rows.get(`privilegedFactorRecoveryClaims/${operationId}`)[field]=value;
    const auditRow=env.db.rows.get(`privilegedFactorRecoveryAudit/${operationId}`);
    auditRow[field==='expiresAt'?'proofExpiresAt':field]=value;
    await assert.rejects(env.adapter.prepare(env.request),denied);
  }
});

test('approval timestamps and factor evidence use exact non-coercible schemas',async()=>{
  const mutations=[row=>{row.approvedAt=String(row.approvedAt);},row=>{row.authTime+=0.5;},
    row=>{row.authTime=Number.NaN;},row=>{row.factorUid='bad/factor';},row=>{row.factorId='email';},
    row=>{delete row.approvedAt;}];
  for(const mutate of mutations){const env=setup(),row=env.db.rows.get(`privilegedFactorApprovals/${operationId}_admin-1`);
    mutate(row);await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
    assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');}
});

test('canonical privileged authority rejects email and enrollment inventory drift',async()=>{
  const mutations=[env=>{env.db.rows.get('users/admin-1').email='other@example.invalid';},
    env=>{delete env.db.rows.get('users/admin-1').email;},env=>{env.users.get('admin-1').email='other@example.invalid';},
    env=>{delete env.users.get('admin-1').email;},env=>{env.users.get('admin-1').multiFactor.enrolledFactors.push(
      {uid:'admin-1-factor',factorId:'totp'});},env=>{env.users.get('admin-1').multiFactor.enrolledFactors.push(
      {uid:'unsupported-factor',factorId:'email'});},env=>{env.users.get('admin-1').multiFactor.enrolledFactors.push(
      {uid:'bad/factor',factorId:'totp'});}];
  for(const mutate of mutations){const env=setup();mutate(env);
    await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
    assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');}
});

test('Package 9 Admin authority requires explicit active and enabled profile state',async()=>{
  const mutations=[profile=>{delete profile.accountState;},profile=>{delete profile.disabled;},
    profile=>{profile.accountState='role-change-pending';},profile=>{profile.disabled=true;}];
  for(const mutate of mutations){const env=setup();mutate(env.db.rows.get('users/admin-1'));
    await assert.rejects(env.mechanism.execute({request:env.request,proof:{}}),denied);
    assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
    assert.equal(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`),false);
    assert.equal(env.db.rows.has(`privilegedFactorRecoveryAudit/${operationId}`),false);}
});

test('recovery operation provenance action shape fingerprint and version are exact',async()=>{
  const mutations=[operation=>{operation.createdBy='admin-2';},operation=>{operation.oldFactorUid='';},
    operation=>{operation.newFactor=null;},operation=>{operation.idempotencyKey='bad key';}];
  for(const mutate of mutations){const env=setup();mutate(env.db.rows.get(`privilegedFactorOperations/${operationId}`).operation);
    await assert.rejects(env.adapter.prepare(env.request),denied);}
  const stale=setup(),context=await stale.adapter.prepare(stale.request);
  stale.db.rows.get(`privilegedFactorOperations/${operationId}`).operation.version=2;
  stale.db.rows.get('users/admin-target').factorOperationLock.version=2;
  await assert.rejects(stale.adapter.claimProof(context,context.proofClaim,audit(context)),denied);
  assert.equal(stale.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
});

test('final claim transaction rejects coherent version drift after preliminary load',async()=>{
  const env=setup(),context=await env.adapter.prepare(env.request);
  env.db.beforeTransaction=(call,rows)=>{if(call===5){rows.get(`privilegedFactorOperations/${operationId}`).operation.version=2;
    rows.get('users/admin-target').factorOperationLock.version=2;}};
  assert.equal(await env.adapter.claimProof(context,context.proofClaim,audit(context)),false);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
  assert.equal(env.db.rows.has(`privilegedFactorRecoveryClaims/${operationId}`),false);
  assert.equal(env.db.rows.has(`privilegedFactorRecoveryAudit/${operationId}`),false);
  assert.equal(env.db.rows.get(`privilegedFactorOperations/${operationId}`).stage,'mechanism-required');
});

test('claim transaction revalidates Admin authority and immutable recovery audit fails closed',async()=>{
  const env=setup(), context=await env.adapter.prepare(env.request);
  env.db.rows.get('users/admin-2').disabled=true;
  await assert.rejects(env.adapter.claimProof(context,context.proofClaim,audit(context)),denied);
  assert.equal(env.db.rows.get(`privilegedFactorRecoveryProofs/${proofId}`).state,'available');
  env.db.rows.get('users/admin-2').disabled=false;
  assert.equal(await env.adapter.claimProof(context,context.proofClaim,audit(context)),true);
  env.db.rows.get(`privilegedFactorRecoveryAudit/${operationId}`).proofId='SUBSTITUTED_PROOF_123456789';
  await assert.rejects(env.adapter.prepare(env.request),denied);
});

test('adapter is local unwired and uses fixed named documents without query or list access',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-transaction-adapter.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-transaction-adapter|createPrivilegedFactorRecoveryTransactionAdapter/);
  assert.doesNotMatch(source,/\.where\(|\.list|\.get\(\)|firebase-admin|initializeApp|process\.env/i);
  for(const collection of ['privilegedFactorOperations','privilegedFactorPrepareAudit','privilegedFactorApprovals',
    'privilegedFactorRecoveryProofs','privilegedFactorRecoveryProofIssuance',
    'privilegedFactorRecoveryClaims','privilegedFactorRecoveryAudit','privilegedFactorRecoveryResumeJobs'])
    assert.match(source,new RegExp(collection));
});
