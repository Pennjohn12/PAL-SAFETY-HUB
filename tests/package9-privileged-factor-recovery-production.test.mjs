import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import crypto from 'node:crypto';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryProofIssuer}=require('../functions/privileged-factor-recovery-proof-issuer');
const {createPrivilegedFactorRecoveryService}=require('../functions/privileged-factor-recovery-service');
const {createPrivilegedFactorRecoveryAccessStore}=require('../functions/privileged-factor-recovery-access-store');
const {createPrivilegedFactorRecoveryProviderWorkflow}=require('../functions/privileged-factor-recovery-provider-workflow');
const {createPrivilegedFactorRecoveryOrchestrator}=require('../functions/privileged-factor-recovery-orchestrator');
const {PEPPER_SCHEMA,createPrivilegedFactorRecoveryPepperStore}=require(
  '../functions/privileged-factor-recovery-pepper-store');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');

const clone=value=>value===undefined?undefined:structuredClone(value);
const now=2_000_000_000,before=[{uid:'old-factor',factorId:'totp'}];
const operationId=derivePrivilegedFactorOperationId({subjectUid:'admin-target',subjectRole:'admin',
  subjectAccessLevel:'admin',action:'lost-factor-recovery',oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors:before,idempotencyKey:'RECOVERY_ISSUER_123456'});
const entropy=byte=>new Uint8Array(32).fill(byte);
const proofId=byte=>Buffer.from(entropy(byte)).toString('base64url');
const capabilityId=Buffer.alloc(16,31).toString('base64url'),capabilitySecret=Buffer.alloc(32,32).toString('base64url');
const capabilityHandle=`P9C1-${capabilityId}-${capabilitySecret}`,pepperKey=new Uint8Array(32).fill(71);
const recoveryCodeId=Buffer.alloc(12,41).toString('base64url'),recoveryCodeSecret=Buffer.alloc(32,42).toString('base64url');
const recoveryCodeHandle=`P9R1-${recoveryCodeId}-${recoveryCodeSecret}`;
const pepperStore={getById:async id=>({keyId:id,key:pepperKey})};
const operation=()=>({policyVersion:POLICY_VERSION,operationId,requestFingerprint:operationId,
  idempotencyKey:'RECOVERY_ISSUER_123456',subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',
  action:'lost-factor-recovery',status:'pending',version:1,oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors:clone(before),approverUids:['admin-1','admin-2'],
  createdBy:'admin-1',createdAt:now,expiresAt:now+900,attempts:1,maxAttempts:5,revokeRequired:true,result:null});
const issueInput=overrides=>({operationId,requestFingerprint:operationId,subjectUid:'admin-target',
  action:'lost-factor-recovery',kind:'recovery-code',verifierUid:'pal-recovery-code-v1',capability:capabilityHandle,...overrides});

class FakeDb{
  constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([key,value])=>[key,clone(value)]));
    this.queue=Promise.resolve();this.directReads=[];this.throwAfterCommit=false;}
  collection(name){return{doc:id=>({path:`${name}/${id}`,get:async()=>{this.directReads.push(`${name}/${id}`);
    return{exists:this.rows.has(`${name}/${id}`),data:()=>clone(this.rows.get(`${name}/${id}`))};}})};}
  async runTransaction(callback){const run=this.queue.then(async()=>{const work=new Map([...this.rows]
      .map(([key,value])=>[key,clone(value)]));const tx={get:async ref=>({exists:work.has(ref.path),
        data:()=>clone(work.get(ref.path))}),create:(ref,value)=>{if(work.has(ref.path))throw Error('collision');
        work.set(ref.path,clone(value));},set:(ref,value)=>{work.set(ref.path,clone(value));},update:(ref,value)=>{if(!work.has(ref.path))throw Error('missing');
        work.set(ref.path,{...work.get(ref.path),...clone(value)});}};const result=await callback(tx);this.rows=work;
      if(this.throwAfterCommit){this.throwAfterCommit=false;throw Error('ambiguous');}return result;});
    this.queue=run.catch(()=>{});return run;}
}
function baseRows(){const op=operation(),verifier=crypto.createHmac('sha256',pepperKey).update(JSON.stringify([
  'P9_RECOVERY_CAPABILITY_RECORD_V1',operationId,'admin-target','lost-factor-recovery',1,capabilityId,capabilitySecret]),'utf8').digest('base64url');return{
  [`privilegedFactorOperations/${operationId}`]:{schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation:op,stage:'mechanism-required',confirmedFactors:clone(before),claimedAttempts:0},
  [`privilegedFactorRecoveryProviderClaims/${operationId}`]:{schemaVersion:'P9_RECOVERY_CODE_CLAIM_V1',operationId,requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',kind:'recovery-code',verifierUid:'pal-recovery-code-v1',generation:1,codeId:Buffer.alloc(12,30).toString('base64url'),consumedAt:now},
  [`privilegedFactorRecoveryCapabilityBindings/${operationId}`]:{schemaVersion:'P9_RECOVERY_CAPABILITY_BINDING_V1',operationId,requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',generation:1,currentCapabilityId:capabilityId,updatedAt:now,replacementAllowedAt:now+15},
  [`privilegedFactorRecoveryCapabilities/${capabilityId}`]:{schemaVersion:'P9_RECOVERY_CAPABILITY_RECORD_V1',capabilityId,generation:1,operationId,requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',pepperKeyId:'pepper-2026',verifier,issuedAt:now,expiresAt:now+300,state:'available',revokedAt:null,replacedByCapabilityId:null,consumedAt:null}};}
function emergencyRows(verifierUid){const rows=baseRows(),op=rows[`privilegedFactorOperations/${operationId}`].operation;
  op.action='emergency-recovery';op.operationId=derivePrivilegedFactorOperationId({subjectUid:op.subjectUid,subjectRole:op.subjectRole,
    subjectAccessLevel:op.subjectAccessLevel,action:op.action,oldFactorUid:op.oldFactorUid,newFactor:op.newFactor,
    beforeFactors:op.beforeFactors,idempotencyKey:op.idempotencyKey});op.requestFingerprint=op.operationId;
  const value=rows[`privilegedFactorOperations/${operationId}`];for(const key of Object.keys(rows))delete rows[key];
  rows[`privilegedFactorOperations/${op.operationId}`]=value;rows[`privilegedFactorRecoveryProviderClaims/${op.operationId}`]=
    {schemaVersion:'P9_OFFLINE_IDENTITY_CLAIM_V1',operationId:op.operationId,requestFingerprint:op.operationId,
      subjectUid:op.subjectUid,action:op.action,kind:'offline-identity',verifierUid,verifiedAt:now,expiresAt:now+300};return{rows,op};}
function issuerOptions(db,randomBytes,at=now){return{db,pepperStore,randomBytes,now:()=>at};}
const denied=error=>error?.code==='permission-denied'&&error.message.length<80;

test('real pepper store selects active material and preserves only allowlisted historical verification',async()=>{
  const oldKey=new Uint8Array(32).fill(11),newKey=new Uint8Array(32).fill(12),reads=[],reader=async id=>{reads.push(id);
    const key=id==='pepper-old'?oldKey:newKey;return{schemaVersion:PEPPER_SCHEMA,keyId:id,
      value:Buffer.from(key).toString('base64url')};},pepper=createPrivilegedFactorRecoveryPepperStore({
      config:{activeKeyId:'pepper-new',keyIds:['pepper-new','pepper-old']},readSecret:reader});
  const freshRows=baseRows();for(const key of [...Object.keys(freshRows)])if(!key.startsWith('privilegedFactorOperations/'))delete freshRows[key];
  const freshDb=new FakeDb(freshRows),freshProvider=createPrivilegedFactorRecoveryProviderWorkflow({db:freshDb,pepperStore:pepper,
    offlineVerifier:{verifyOperation:async()=>{throw Error('unused');}},randomBytes:crypto.randomBytes,now:()=>now}),
    freshAccess=createPrivilegedFactorRecoveryAccessStore({db:freshDb,pepperStore:pepper,randomBytes:crypto.randomBytes,now:()=>now});
  const rotated=await freshProvider.rotateRecoveryCodes({subjectUid:'admin-target'}),issuedCapability=
    await freshAccess.issueCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',actorUid:'admin-1'});
  assert.equal(freshDb.rows.get('privilegedFactorRecoveryCodeSets/admin-target').pepperKeyId,'pepper-new');
  const newCapId=/^P9C1-([A-Za-z0-9_-]{22})-/.exec(issuedCapability.capability)[1];assert.equal(
    freshDb.rows.get(`privilegedFactorRecoveryCapabilities/${newCapId}`).pepperKeyId,'pepper-new');
  const persisted=JSON.stringify([...freshDb.rows.values()]);assert.equal(persisted.includes(Buffer.from(newKey).toString('base64url')),false);
  assert.equal(persisted.includes(rotated.recoveryCodes[0]),false);assert.equal(persisted.includes(issuedCapability.capability),false);

  const historicalRows=baseRows(),historicalCap=historicalRows[`privilegedFactorRecoveryCapabilities/${capabilityId}`];
  historicalCap.pepperKeyId='pepper-old';historicalCap.verifier=crypto.createHmac('sha256',oldKey).update(JSON.stringify([
    'P9_RECOVERY_CAPABILITY_RECORD_V1',operationId,'admin-target','lost-factor-recovery',1,capabilityId,capabilitySecret]),'utf8').digest('base64url');
  delete historicalRows[`privilegedFactorRecoveryProviderClaims/${operationId}`];const historicalVerifier=crypto.createHmac('sha256',oldKey)
    .update(JSON.stringify(['P9_RECOVERY_CODE_SET_V1','admin-target',1,recoveryCodeId,recoveryCodeSecret]),'utf8').digest('base64url'),
    entries=[{codeId:recoveryCodeId,verifier:historicalVerifier,state:'available',consumedAt:null,consumedByOperationId:null}];
  for(let i=1;i<10;i++)entries.push({codeId:Buffer.alloc(12,i).toString('base64url'),verifier:Buffer.alloc(32,i).toString('base64url'),
    state:'available',consumedAt:null,consumedByOperationId:null});entries.sort((a,b)=>a.codeId<b.codeId?-1:a.codeId>b.codeId?1:0);
  historicalRows['privilegedFactorRecoveryCodeSets/admin-target']={schemaVersion:'P9_RECOVERY_CODE_SET_V1',subjectUid:'admin-target',
    generation:1,pepperKeyId:'pepper-old',createdAt:now,codes:entries};const historicalDb=new FakeDb(historicalRows),
    historicalProvider=createPrivilegedFactorRecoveryProviderWorkflow({db:historicalDb,pepperStore:pepper,
      offlineVerifier:{verifyOperation:async()=>{throw Error('unused');}},randomBytes:crypto.randomBytes,now:()=>now}),
    historicalAccess=createPrivilegedFactorRecoveryAccessStore({db:historicalDb,pepperStore:pepper,
      randomBytes:crypto.randomBytes,now:()=>now});
  await historicalAccess.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:capabilityHandle});const providerOutcome=await historicalProvider.verifyRecoveryCode({operationId,
      requestFingerprint:operationId,subjectUid:'admin-target',action:'lost-factor-recovery',recoveryCode:recoveryCodeHandle});
  const historicalIssuer=createPrivilegedFactorRecoveryProofIssuer({db:historicalDb,pepperStore:pepper,
    randomBytes:()=>entropy(29),now:()=>now});assert.equal((await historicalIssuer.issue({...providerOutcome,
      capability:capabilityHandle})).proofId,proofId(29));assert.ok(reads.includes('pepper-old'));

  const removedReads=[],removed=createPrivilegedFactorRecoveryPepperStore({config:{activeKeyId:'pepper-new',keyIds:['pepper-new']},
    readSecret:async id=>{removedReads.push(id);return reader(id);}}),removedRows=clone(historicalRows),removedDb=new FakeDb(removedRows),
    removedAccess=createPrivilegedFactorRecoveryAccessStore({db:removedDb,pepperStore:removed,randomBytes:crypto.randomBytes,now:()=>now}),
    removedProvider=createPrivilegedFactorRecoveryProviderWorkflow({db:removedDb,pepperStore:removed,
      offlineVerifier:{verifyOperation:async()=>{throw Error('unused');}},randomBytes:crypto.randomBytes,now:()=>now}),
    removedIssuer=createPrivilegedFactorRecoveryProofIssuer({db:removedDb,pepperStore:removed,randomBytes:()=>entropy(30),now:()=>now});
  const beforeRows=JSON.stringify([...removedDb.rows]);await assert.rejects(removedAccess.verifyCapability({operationId,
    subjectUid:'admin-target',action:'lost-factor-recovery',capability:capabilityHandle}),denied);
  await assert.rejects(removedProvider.verifyRecoveryCode({operationId,requestFingerprint:operationId,
    subjectUid:'admin-target',action:'lost-factor-recovery',recoveryCode:recoveryCodeHandle}),denied);
  await assert.rejects(removedIssuer.issue(issueInput()),denied);assert.deepEqual(removedReads,[]);
  assert.equal(JSON.stringify([...removedDb.rows]),beforeRows);
});

test('issuer creates one non-secret available proof and ambiguous retry returns the same handle',async()=>{
  const db=new FakeDb(baseRows());let next=1;const issuer=createPrivilegedFactorRecoveryProofIssuer(
    issuerOptions(db,()=>entropy(next++)));db.throwAfterCommit=true;
  await assert.rejects(issuer.issue(issueInput()),denied);
  const result=await issuer.issue(issueInput());assert.deepEqual(result,{proofId:proofId(1)});
  assert.equal([...db.rows.keys()].filter(key=>key.startsWith('privilegedFactorRecoveryProofs/')).length,1);
  const stored=db.rows.get(`privilegedFactorRecoveryProofs/${proofId(1)}`);
  assert.deepEqual(stored,{schemaVersion:'P9_RECOVERY_PROOF_V1',proofId:proofId(1),kind:'recovery-code',
    operationId,requestFingerprint:operationId,subjectUid:'admin-target',verifiedAt:now,expiresAt:now+300,
    verifierUid:'pal-recovery-code-v1',state:'available',consumedAt:null,consumedByOperationId:null});
  assert.equal(db.rows.get(`privilegedFactorRecoveryCapabilities/${capabilityId}`).state,'consumed');
  const serialized=JSON.stringify([...db.rows.values()]);
  for(const forbidden of ['rawCode','token','document','identityEvidence','totpSecret'])
    assert.equal(serialized.includes(forbidden),false);
});

test('issuer rejects collision changed binding expiry verifier and unsupported evidence with zero write',async()=>{
  const cases=[
    env=>env.db.rows.set(`privilegedFactorRecoveryProofs/${proofId(7)}`,{occupied:true}),
    env=>{env.db.rows.get(`privilegedFactorOperations/${operationId}`).operation.expiresAt=now-1;},
    env=>{env.input.verifierUid='different-provider';},
    env=>{env.input.rawCode='never-store';},
    env=>{env.random=()=>new Uint8Array(31);},
    env=>{env.db.rows.get(`privilegedFactorOperations/${operationId}`).operation.attempts='1';},
    env=>{env.db.rows.delete(`privilegedFactorRecoveryProviderClaims/${operationId}`);},
    env=>{env.input.capability=env.input.capability.slice(0,-1)+(env.input.capability.endsWith('A')?'B':'A');},
    env=>{env.db.rows.get(`privilegedFactorRecoveryCapabilityBindings/${operationId}`).generation=2;},
    env=>{env.db.rows.get(`privilegedFactorRecoveryCapabilities/${capabilityId}`).expiresAt=now-1;}
  ];
  for(const mutate of cases){const env={db:new FakeDb(baseRows()),input:issueInput(),random:()=>entropy(7)};
    mutate(env);const issuer=createPrivilegedFactorRecoveryProofIssuer(issuerOptions(env.db,()=>env.random()));
    await assert.rejects(issuer.issue(env.input),denied);
    assert.equal(env.db.rows.has(`privilegedFactorRecoveryProofIssuance/${operationId}`),false);}
  const db=new FakeDb(baseRows()),issuer=createPrivilegedFactorRecoveryProofIssuer(issuerOptions(db,()=>entropy(8)));
  await issuer.issue(issueInput());await assert.rejects(issuer.issue(issueInput({verifierUid:'different-provider'})),denied);
  assert.equal([...db.rows.keys()].filter(key=>key.startsWith('privilegedFactorRecoveryProofs/')).length,1);
  const expired=createPrivilegedFactorRecoveryProofIssuer(issuerOptions(db,()=>entropy(12),now+301));
  await assert.rejects(expired.issue(issueInput()),denied);
});

test('offline proof verifier must be a distinct third human',async()=>{
  for(const verifierUid of ['pal-recovery-code-v1','admin-target','admin-1','admin-2']){
    const {rows,op}=emergencyRows(verifierUid),db=new FakeDb(rows),issuer=createPrivilegedFactorRecoveryProofIssuer(
      issuerOptions(db,()=>entropy(9)));
    await assert.rejects(issuer.issue({operationId:op.operationId,requestFingerprint:op.operationId,
      subjectUid:op.subjectUid,action:op.action,kind:'offline-identity',verifierUid,capability:null}),denied);
  }
});

test('issuer creates a valid offline proof for one distinct third human',async()=>{
  const {rows,op}=emergencyRows('office-verifier'),db=new FakeDb(rows),issuer=createPrivilegedFactorRecoveryProofIssuer(
    issuerOptions(db,()=>entropy(13)));
  const result=await issuer.issue({operationId:op.operationId,requestFingerprint:op.operationId,
    subjectUid:op.subjectUid,action:op.action,kind:'offline-identity',verifierUid:'office-verifier',capability:null});
  assert.equal(result.proofId,proofId(13));
  assert.equal(db.rows.get(`privilegedFactorRecoveryProofs/${result.proofId}`).verifierUid,'office-verifier');
});

function serviceSeed(){const rows=baseRows(),op=rows[`privilegedFactorOperations/${operationId}`].operation;
  rows[`privilegedFactorPrepareAudit/${operationId}`]={policyVersion:POLICY_VERSION,operationId,
    requestFingerprint:operationId,subjectUid:'admin-target',subjectRole:'admin',action:op.action,
    createdBy:'admin-1',approverUids:['admin-1','admin-2'],createdAt:now};
  rows['users/admin-target']={uid:'admin-target',role:'admin',accessLevel:'admin',
    accountState:'factor-recovery-pending',disabled:true,factorOperationLock:{operationId,version:1}};
  for(const id of ['admin-1','admin-2']){rows[`users/${id}`]={uid:id,email:`${id}@example.invalid`,role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false};rows[`privilegedFactorApprovals/${operationId}_${id}`]=
      {operationId,requestFingerprint:operationId,subjectUid:'admin-target',action:op.action,adminUid:id,
        approvedAt:now,authTime:now,factorUid:`${id}-factor`,factorId:'totp'};}
  return rows;}
function authBoundary(db){const users=new Map([['admin-target',{uid:'admin-target',disabled:false,emailVerified:true,
    multiFactor:{enrolledFactors:clone(before)}}]]);for(const id of ['admin-1','admin-2'])users.set(id,{uid:id,
      email:`${id}@example.invalid`,disabled:false,emailVerified:true,
      tokensValidAfterTime:new Date((now-3600)*1000).toISOString(),
      multiFactor:{enrolledFactors:[{uid:`${id}-factor`,factorId:'totp'}]}});
  const calls=[];return{users,calls,api:{getUser:async id=>clone(users.get(id)),updateUser:async(id,value)=>{
    const proof=[...db.rows.values()].find(row=>row?.schemaVersion==='P9_RECOVERY_PROOF_V1');
    assert.equal(proof.state,'consumed');calls.push(['clear',id,clone(value)]);users.get(id).multiFactor.enrolledFactors=[];},
  revokeRefreshTokens:async id=>{const proof=[...db.rows.values()].find(row=>row?.schemaVersion==='P9_RECOVERY_PROOF_V1');
    assert.equal(proof.state,'consumed');calls.push(['revoke',id]);}}};}

test('service reads one exact proof handle then uses adapter replay without rereading client proof',async()=>{
  const db=new FakeDb(serviceSeed()),issuer=createPrivilegedFactorRecoveryProofIssuer(
    issuerOptions(db,()=>entropy(10)));const issued=await issuer.issue(issueInput());db.directReads=[];
  const auth=authBoundary(db),service=createPrivilegedFactorRecoveryService({db,authApi:auth.api,now:()=>now});
  assert.deepEqual(await service.recover({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    proofId:issued.proofId}),{status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false});
  assert.deepEqual(db.directReads,[`privilegedFactorRecoveryProofs/${issued.proofId}`]);
  assert.deepEqual(auth.calls.filter(call=>call[0]==='clear'),[['clear','admin-target',{multiFactor:null}]]);
  assert.deepEqual(await service.recover({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    proofId:null}),{status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:true});
  assert.deepEqual(db.directReads,[`privilegedFactorRecoveryProofs/${issued.proofId}`]);
});

test('actual provider issuer service and orchestrator replay one post-claim failure without second consumption',async()=>{
  const rows=serviceSeed();delete rows[`privilegedFactorRecoveryProviderClaims/${operationId}`];
  const codeVerifier=crypto.createHmac('sha256',pepperKey).update(JSON.stringify([
    'P9_RECOVERY_CODE_SET_V1','admin-target',1,recoveryCodeId,recoveryCodeSecret]),'utf8').digest('base64url');
  const codes=[{codeId:recoveryCodeId,verifier:codeVerifier,state:'available',consumedAt:null,consumedByOperationId:null}];
  for(let i=1;i<10;i++)codes.push({codeId:Buffer.alloc(12,i).toString('base64url'),
    verifier:Buffer.alloc(32,i).toString('base64url'),state:'available',consumedAt:null,consumedByOperationId:null});
  codes.sort((a,b)=>a.codeId<b.codeId?-1:a.codeId>b.codeId?1:0);
  rows['privilegedFactorRecoveryCodeSets/admin-target']={schemaVersion:'P9_RECOVERY_CODE_SET_V1',subjectUid:'admin-target',
    generation:1,pepperKeyId:'pepper-2026',createdAt:now,codes};
  const db=new FakeDb(rows),storePepper={getActive:async()=>({keyId:'pepper-2026',key:pepperKey}),
    getById:async id=>({keyId:id,key:pepperKey})},accessStore=createPrivilegedFactorRecoveryAccessStore({db,
      pepperStore:storePepper,randomBytes:crypto.randomBytes,now:()=>now}),providerWorkflow=
    createPrivilegedFactorRecoveryProviderWorkflow({db,pepperStore:storePepper,
      offlineVerifier:{verifyOperation:async()=>{throw Error('unused');}},randomBytes:crypto.randomBytes,now:()=>now}),
    proofIssuer=createPrivilegedFactorRecoveryProofIssuer(issuerOptions(db,()=>entropy(21))),auth=authBoundary(db);
  let revokeAttempts=0;const failingAuth={...auth.api,revokeRefreshTokens:async id=>{revokeAttempts++;
    if(revokeAttempts===1)throw Error('ambiguous after proof claim');return auth.api.revokeRefreshTokens(id);}},
    recoveryService=createPrivilegedFactorRecoveryService({db,authApi:failingAuth,now:()=>now}),session={uid:'admin-target',
      email:'admin@example.invalid',authDisabled:false,emailVerified:true,profileRole:'admin',profileAccessLevel:'admin',
      profileAccountState:'factor-recovery-pending',profileDisabled:true,authTime:now,tokensValidAfterTime:now-1},
    orchestrator=createPrivilegedFactorRecoveryOrchestrator({db,accessStore,authPolicy:{
      requireSurvivingSession:async()=>session,requireOfflineVerifier:async()=>{throw Error('unused');}},providerWorkflow,
      proofIssuer,recoveryService,resumeWorker:{run:async()=>{throw Error('unused');}},now:()=>now}),request={data:{operationId,
      capability:capabilityHandle,recoveryCode:recoveryCodeHandle}};
  await assert.rejects(orchestrator.startLostFactorRecovery(request),denied);
  const claim=db.rows.get(`privilegedFactorRecoveryClaims/${operationId}`),job=db.rows.get(
    `privilegedFactorRecoveryResumeJobs/${operationId}`),proof=db.rows.get(`privilegedFactorRecoveryProofs/${claim.proofId}`),
    code=db.rows.get('privilegedFactorRecoveryCodeSets/admin-target').codes.find(x=>x.codeId===recoveryCodeId),cap=
    db.rows.get(`privilegedFactorRecoveryCapabilities/${capabilityId}`);
  assert.equal(proof.state,'consumed');assert.equal(job.executionStage,'pre-revoke');assert.equal(code.state,'consumed');
  assert.equal(cap.state,'consumed');const consumed={code:code.consumedAt,cap:cap.consumedAt,proof:proof.consumedAt};
  assert.deepEqual(await orchestrator.startLostFactorRecovery(request),{status:'RECOVERY_QUEUED',duplicate:true});
  const replayCode=db.rows.get('privilegedFactorRecoveryCodeSets/admin-target').codes.find(x=>x.codeId===recoveryCodeId),
    replayCap=db.rows.get(`privilegedFactorRecoveryCapabilities/${capabilityId}`),replayProof=
    db.rows.get(`privilegedFactorRecoveryProofs/${claim.proofId}`);
  assert.deepEqual({code:replayCode.consumedAt,cap:replayCap.consumedAt,proof:replayProof.consumedAt},consumed);
  assert.equal(revokeAttempts,1);assert.equal([...db.rows.keys()].filter(k=>k.startsWith('privilegedFactorRecoveryProofs/')).length,1);
});

test('post-claim issuer replay rejects missing or mismatched shared claim and proof consumption',async()=>{
  const mutations=[
    db=>db.rows.delete(`privilegedFactorRecoveryClaims/${operationId}`),
    db=>{db.rows.get(`privilegedFactorRecoveryProofs/${proofId(22)}`).consumedByOperationId='b'.repeat(64);},
    db=>{db.rows.get(`privilegedFactorRecoveryProofs/${proofId(22)}`).consumedAt=now+1;},
    db=>{const row=db.rows.get(`privilegedFactorRecoveryProofs/${proofId(22)}`);row.state='available';row.consumedAt=null;
      row.consumedByOperationId=null;}
  ];
  for(const mutate of mutations){const db=new FakeDb(serviceSeed()),issuer=createPrivilegedFactorRecoveryProofIssuer(
      issuerOptions(db,()=>entropy(22))),issued=await issuer.issue(issueInput()),auth=authBoundary(db),
      service=createPrivilegedFactorRecoveryService({db,authApi:auth.api,now:()=>now});
    await service.recover({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:issued.proofId});
    mutate(db);await assert.rejects(issuer.issue(issueInput()),denied);}
});

test('service rejects proof bypass malformed records extra authority and broader Auth mutation',async()=>{
  const db=new FakeDb(serviceSeed()),auth=authBoundary(db),service=createPrivilegedFactorRecoveryService({db,
    authApi:auth.api,now:()=>now});
  const requests=[
    {operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:proofId(11)},
    {operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:null,role:'admin'},
    {operationId,subjectUid:'admin-target',action:'replace',proofId:proofId(11)},
    {operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:'bad/path'}
  ];
  for(const request of requests)await assert.rejects(service.recover(request),denied);
  assert.equal(auth.calls.length,0);
});

test('service and adapter reject orphan mismatched and corrupt issuance before Auth mutation',async()=>{
  const orphanDb=new FakeDb(serviceSeed()),orphanAuth=authBoundary(orphanDb);
  orphanDb.rows.set(`privilegedFactorRecoveryProofs/${proofId(14)}`,{schemaVersion:'P9_RECOVERY_PROOF_V1',
    proofId:proofId(14),kind:'recovery-code',operationId,requestFingerprint:operationId,
    subjectUid:'admin-target',verifiedAt:now,expiresAt:now+100,verifierUid:'pal-recovery-code-v1',
    state:'available',consumedAt:null,consumedByOperationId:null});
  const orphanService=createPrivilegedFactorRecoveryService({db:orphanDb,authApi:orphanAuth.api,now:()=>now});
  await assert.rejects(orphanService.recover({operationId,subjectUid:'admin-target',
    action:'lost-factor-recovery',proofId:proofId(14)}),denied);
  assert.equal(orphanAuth.calls.length,0);
  assert.equal(orphanDb.rows.get(`privilegedFactorRecoveryProofs/${proofId(14)}`).state,'available');

  const mismatchDb=new FakeDb(serviceSeed()),issuer=createPrivilegedFactorRecoveryProofIssuer(
    issuerOptions(mismatchDb,()=>entropy(15)));await issuer.issue(issueInput());
  mismatchDb.rows.set(`privilegedFactorRecoveryProofs/${proofId(16)}`,{schemaVersion:'P9_RECOVERY_PROOF_V1',
    proofId:proofId(16),kind:'recovery-code',operationId,requestFingerprint:operationId,
    subjectUid:'admin-target',verifiedAt:now,expiresAt:now+100,verifierUid:'pal-recovery-code-v1',
    state:'available',consumedAt:null,consumedByOperationId:null});
  const mismatchAuth=authBoundary(mismatchDb),mismatchService=createPrivilegedFactorRecoveryService({db:mismatchDb,
    authApi:mismatchAuth.api,now:()=>now});
  await assert.rejects(mismatchService.recover({operationId,subjectUid:'admin-target',
    action:'lost-factor-recovery',proofId:proofId(16)}),denied);
  assert.equal(mismatchAuth.calls.length,0);
  assert.equal(mismatchDb.rows.get(`privilegedFactorRecoveryProofs/${proofId(16)}`).state,'available');

  const replayDb=new FakeDb(serviceSeed()),replayIssuer=createPrivilegedFactorRecoveryProofIssuer(
    issuerOptions(replayDb,()=>entropy(17))),issued=await replayIssuer.issue(issueInput());
  const replayAuth=authBoundary(replayDb),replayService=createPrivilegedFactorRecoveryService({db:replayDb,
    authApi:replayAuth.api,now:()=>now});
  await replayService.recover({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',proofId:issued.proofId});
  const mutations=[row=>{row.extra=true;},()=>replayDb.rows.delete(`privilegedFactorRecoveryProofIssuance/${operationId}`)];
  for(const mutate of mutations){const row=replayDb.rows.get(`privilegedFactorRecoveryProofIssuance/${operationId}`);
    if(!row)break;const beforeCalls=replayAuth.calls.length;mutate(row);
    await assert.rejects(replayService.recover({operationId,subjectUid:'admin-target',
      action:'lost-factor-recovery',proofId:null}),denied);assert.equal(replayAuth.calls.length,beforeCalls);
    if(row.extra)delete row.extra;}
});

test('issuer and service stay unwired without query secret provider or callable surfaces',()=>{
  const issuer=fs.readFileSync(new URL('../functions/privileged-factor-recovery-proof-issuer.js',import.meta.url),'utf8');
  const service=fs.readFileSync(new URL('../functions/privileged-factor-recovery-service.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-(?:proof-issuer|service)|createPrivilegedFactorRecoveryService/);
  for(const source of [issuer,service])assert.doesNotMatch(source,
    /\.where\(|\.list|onCall|onRequest|firebase-functions|firebase-admin|process\.env|defineSecret|https?:\/\//i);
  assert.doesNotMatch(service,/createPrivilegedFactorRecoveryProofIssuer|rawCode|offlineEvidence|listUsers|createUser|deleteUser/);
  assert.doesNotMatch(issuer,/updateUser|revokeRefreshTokens|rawCode|totpSecret|phoneNumber/);
});
