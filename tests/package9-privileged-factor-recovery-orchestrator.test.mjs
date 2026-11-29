import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryOrchestrator}=require('../functions/privileged-factor-recovery-orchestrator');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');
const now=2_300_000_000,denied=e=>e?.code==='permission-denied'
  &&e.message==='Privileged factor recovery orchestration denied.';
function operation(action){const beforeFactors=[{uid:'old-factor',factorId:'totp'}],operationId=derivePrivilegedFactorOperationId({
  subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',action,oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors,idempotencyKey:'ORCHESTRATOR_TEST_1234'});
  const op={policyVersion:POLICY_VERSION,operationId,requestFingerprint:operationId,idempotencyKey:'ORCHESTRATOR_TEST_1234',
    subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',action,status:'pending',version:1,
    oldFactorUid:'old-factor',newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors,approverUids:['admin-1','admin-2'],
    createdBy:'admin-1',createdAt:now,expiresAt:now+900,attempts:1,maxAttempts:5,revokeRequired:true,result:null};
  return{op,wrapper:{schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation:op,stage:'mechanism-required',
    confirmedFactors:structuredClone(beforeFactors),claimedAttempts:0}};}
const rawCapability=`P9C1-${'A'.repeat(22)}-${'B'.repeat(43)}`,rawCode=`P9R1-${'C'.repeat(16)}-${'D'.repeat(43)}`;
function deps(action='lost-factor-recovery',overrides={}){const seeded=operation(action),calls=[];
  const db={collection:name=>({doc:id=>({get:async()=>{calls.push(['read',name,id]);return{exists:true,data:()=>seeded.wrapper};}})})};
  const capabilityProjection={schemaVersion:'P9_RECOVERY_CAPABILITY_V1',capabilityId:'A'.repeat(22),
    operationId:seeded.op.operationId,requestFingerprint:seeded.op.operationId,subjectUid:'admin-target',action,
    issuedAt:now,expiresAt:now+300,state:'available',consumedAt:null};
  const session={uid:'admin-target',email:'admin@example.invalid',authDisabled:false,emailVerified:true,profileRole:'admin',
    profileAccessLevel:'admin',profileAccountState:'factor-recovery-pending',profileDisabled:true,authTime:now,
    tokensValidAfterTime:now-1};
  const evidence={uid:'office-verifier',email:'office@example.invalid',role:'office',factorType:'totp',factorUid:'vf-1',
    authTime:now,ageSeconds:0};
  const base={db,accessStore:{verifyCapability:async value=>{calls.push(['capability',value]);return{generation:1,capability:capabilityProjection};}},
    authPolicy:{requireSurvivingSession:async()=>{calls.push(['session']);return session;},requireOfflineVerifier:async()=>{
      calls.push(['verifier']);return evidence;}},providerWorkflow:{verifyRecoveryCode:async value=>{calls.push(['provider',value]);
      return{operationId:seeded.op.operationId,requestFingerprint:seeded.op.operationId,subjectUid:'admin-target',action,
        kind:'recovery-code',verifierUid:'pal-recovery-code-v1'};},verifyOfflineIdentity:async value=>{calls.push(['provider',value]);
      return{operationId:seeded.op.operationId,requestFingerprint:seeded.op.operationId,subjectUid:'admin-target',action,
        kind:'offline-identity',verifierUid:'office-verifier'};}},proofIssuer:{issue:async value=>{calls.push(['issuer',value]);
      return{proofId:'P'.repeat(43)};}},recoveryService:{recover:async value=>{calls.push(['service',value]);
      return{status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false};}},resumeWorker:{run:async value=>{calls.push(['worker',value]);
      return{status:'IDLE'};}},now:()=>now};
  return{seeded,calls,service:createPrivilegedFactorRecoveryOrchestrator({...base,...overrides})};}

test('lost recovery derives authority and calls capability session provider issuer service in order',async()=>{
  const env=deps(),id=env.seeded.op.operationId,result=await env.service.startLostFactorRecovery({auth:{uid:'admin-target'},
    data:{operationId:id,capability:rawCapability,recoveryCode:rawCode}});
  assert.deepEqual(result,{status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false});
  assert.deepEqual(env.calls.map(x=>x[0]),['read','capability','session','provider','issuer','service']);
  assert.deepEqual(env.calls[3][1],{operationId:id,requestFingerprint:id,subjectUid:'admin-target',
    action:'lost-factor-recovery',recoveryCode:rawCode});
  assert.equal(env.calls[4][1].capability,rawCapability);assert.equal(JSON.stringify(result).includes(rawCode),false);
});

test('same exact start retries through persisted provider and issuer evidence and uses null proof after claim',async()=>{
  const env=deps(),id=env.seeded.op.operationId,request={data:{operationId:id,capability:rawCapability,recoveryCode:rawCode}};
  await env.service.startLostFactorRecovery(request);env.seeded.wrapper.stage='proof-consumed';
  await env.service.startLostFactorRecovery(request);const services=env.calls.filter(x=>x[0]==='service');
  assert.equal(services.length,2);assert.equal(services[0][1].proofId,'P'.repeat(43));assert.equal(services[1][1].proofId,null);
  assert.equal(env.calls.filter(x=>x[0]==='provider').length,2);assert.equal(env.calls.filter(x=>x[0]==='issuer').length,2);
});

test('lost recovery rejects browser authority and stops before provider on session or capability failure',async()=>{
  for(const data of [{operationId:operation('lost-factor-recovery').op.operationId,capability:rawCapability,recoveryCode:rawCode,
    subjectUid:'admin-target'},{operationId:'x',capability:rawCapability,recoveryCode:rawCode}]){
    const env=deps();await assert.rejects(env.service.startLostFactorRecovery({data}),denied);
    assert.equal(env.calls.some(x=>x[0]==='provider'),false);
  }
  const env=deps('lost-factor-recovery',{accessStore:{verifyCapability:async()=>{throw Error('secret backend detail');}}});
  await assert.rejects(env.service.startLostFactorRecovery({data:{operationId:env.seeded.op.operationId,
    capability:rawCapability,recoveryCode:rawCode}}),denied);assert.deepEqual(env.calls.map(x=>x[0]),['read']);
  const session=deps('lost-factor-recovery',{authPolicy:{requireSurvivingSession:async()=>{throw Error('private session');},
    requireOfflineVerifier:async()=>{}}});await assert.rejects(session.service.startLostFactorRecovery({data:{
      operationId:session.seeded.op.operationId,capability:rawCapability,recoveryCode:rawCode}}),denied);
  assert.equal(session.calls.some(x=>x[0]==='provider'),false);
});

test('invalid provider or issuer projections stop the chain and every dependency error is redacted',async()=>{
  const badProvider=deps('lost-factor-recovery',{providerWorkflow:{verifyRecoveryCode:async()=>({private:'value'}),
    verifyOfflineIdentity:async()=>{}}}),request=env=>({data:{operationId:env.seeded.op.operationId,
      capability:rawCapability,recoveryCode:rawCode}});
  await assert.rejects(badProvider.service.startLostFactorRecovery(request(badProvider)),denied);
  assert.equal(badProvider.calls.some(x=>x[0]==='issuer'||x[0]==='service'),false);
  const badIssuer=deps('lost-factor-recovery',{proofIssuer:{issue:async()=>({proofId:'P'.repeat(43),extra:'secret'})}});
  await assert.rejects(badIssuer.service.startLostFactorRecovery(request(badIssuer)),denied);
  assert.equal(badIssuer.calls.some(x=>x[0]==='service'),false);
});

test('emergency recovery binds the server authorized verifier to the provider outcome',async()=>{
  const env=deps('emergency-recovery'),id=env.seeded.op.operationId;
  assert.deepEqual(await env.service.startEmergencyRecovery({auth:{uid:'office-verifier'},data:{operationId:id}}),
    {status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:false});
  assert.deepEqual(env.calls.map(x=>x[0]),['read','verifier','provider','issuer','service']);
  assert.equal(env.calls[2][1].authorizedVerifierUid,'office-verifier');assert.equal(env.calls[3][1].capability,null);
  const mismatch=deps('emergency-recovery',{providerWorkflow:{verifyRecoveryCode:async()=>{},verifyOfflineIdentity:async()=>({
    operationId:id,requestFingerprint:id,subjectUid:'admin-target',action:'emergency-recovery',kind:'offline-identity',
    verifierUid:'different-verifier'})}});
  await assert.rejects(mismatch.service.startEmergencyRecovery({data:{operationId:mismatch.seeded.op.operationId}}),denied);
  assert.equal(mismatch.calls.some(x=>x[0]==='issuer'),false);
});

test('trusted resume event validates the shared job claim binding and returns bounded status',async()=>{
  const env=deps(),id=env.seeded.op.operationId,claim={schemaVersion:'P9_FACTOR_RECOVERY_TRANSACTION_V1',operationId:id,
    requestFingerprint:id,subjectUid:'admin-target',action:'lost-factor-recovery',version:1,proofId:'P'.repeat(43),
    kind:'recovery-code',verifierUid:'pal-recovery-code-v1',verifiedAt:now,expiresAt:now+300,consumedAt:now+1},
    job={schemaVersion:'P9_FACTOR_RECOVERY_RESUME_JOB_V1',jobId:id,operationId:id,requestFingerprint:id,
      subjectUid:'admin-target',action:'lost-factor-recovery',proofId:'P'.repeat(43),status:'pending',executionStage:'claimed',
      attempts:0,maxAttempts:5,leaseId:null,leaseExpiresAt:null,createdAt:now+1,updatedAt:now+1,completedAt:null};
  assert.deepEqual(await env.service.runResumeJob({documentId:id,job,claim}),{status:'IDLE'});
  assert.deepEqual(env.calls.at(-1),['worker',{operationId:id,subjectUid:'admin-target',action:'lost-factor-recovery'}]);
  await assert.rejects(env.service.runResumeJob({documentId:'b'.repeat(64),job,claim}),denied);
});

test('orchestrator remains unwired and contains no platform construction query logging or secret source',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-orchestrator.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-orchestrator|createPrivilegedFactorRecoveryOrchestrator/);
  assert.doesNotMatch(source,/firebase-admin|firebase-functions|onCall|onRequest|process\.env|defineSecret|console\.|logger\.|\.where\(|\.list/i);
  assert.doesNotMatch(source,/startLostFactorRecovery\s*:\s*async\s*\([^)]*operationId/);
});
