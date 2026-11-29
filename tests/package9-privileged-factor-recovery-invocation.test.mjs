import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require=createRequire(import.meta.url);
const invocation=require('../functions/privileged-factor-recovery-invocation');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');
const now=2_200_000_000,before=[{uid:'old-factor',factorId:'totp'}];
const denied=error=>error?.code==='permission-denied'
  &&error.message==='Privileged factor recovery invocation denied.';
function operation(action='lost-factor-recovery'){
  const operationId=derivePrivilegedFactorOperationId({subjectUid:'admin-target',subjectRole:'admin',
    subjectAccessLevel:'admin',action,oldFactorUid:'old-factor',newFactor:{uid:'new-factor',factorId:'totp'},
    beforeFactors:before,idempotencyKey:'INVOCATION_POLICY_1234'});
  const op={policyVersion:POLICY_VERSION,operationId,requestFingerprint:operationId,
    idempotencyKey:'INVOCATION_POLICY_1234',subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',
    action,status:'pending',version:1,oldFactorUid:'old-factor',newFactor:{uid:'new-factor',factorId:'totp'},
    beforeFactors:structuredClone(before),approverUids:['admin-1','admin-2'],createdBy:'admin-1',createdAt:now,
    expiresAt:now+900,attempts:1,maxAttempts:5,revokeRequired:true,result:null};
  return {op,wrapper:{schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation:op,stage:'mechanism-required',
    confirmedFactors:structuredClone(before),claimedAttempts:0}};
}
const capability=op=>({schemaVersion:'P9_RECOVERY_CAPABILITY_V1',capabilityId:'A'.repeat(22),
  operationId:op.operationId,requestFingerprint:op.operationId,subjectUid:op.subjectUid,action:op.action,
  issuedAt:now,expiresAt:now+300,state:'available',consumedAt:null});
const freshEvidence=(overrides={})=>({uid:'admin-target',email:'admin@example.invalid',role:'admin',
  factorType:'totp',factorUid:'factor-1',authTime:now,ageSeconds:0,...overrides});

test('rotation derives the subject from fresh MFA and accepts only empty browser data',async()=>{
  const calls=[];const authPolicy={requireFreshMfa:async request=>{calls.push(['auth',request]);return freshEvidence();}};
  const readSubjectState=async id=>{calls.push(['state',id]);return{uid:id,email:'admin@example.invalid',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false,factorOperationLock:null};};
  const rateLimiter={consume:async value=>{calls.push(['limit',value]);return{allowed:true,remaining:2,resetAt:now+3600};}};
  const codes=Array.from({length:10},(_,index)=>'P9R1-'+Buffer.alloc(12,index+1).toString('base64url')
    +'-'+Buffer.alloc(32,index+1).toString('base64url'));
  const providerWorkflow={rotateRecoveryCodes:async value=>{calls.push(['rotate',value]);return{generation:1,recoveryCodes:codes};}};
  const service=invocation.createPrivilegedFactorRecoveryRotationInvocation({authPolicy,readSubjectState,
    rateLimiter,providerWorkflow,now:()=>now});const request={auth:{uid:'admin-target'},data:{}};
  assert.deepEqual(await service.rotateRecoveryCodes(request),{generation:1,recoveryCodes:codes});
  assert.deepEqual(calls.slice(1),[['state','admin-target'],['limit',{subjectUid:'admin-target',
    action:'rotate-recovery-codes',limit:3,windowSeconds:3600}],['rotate',{subjectUid:'admin-target'}]]);
  await assert.rejects(service.rotateRecoveryCodes({...request,data:{subjectUid:'victim'}}),denied);
});

test('rotation authenticates and validates server-clock freshness before charging quota',async()=>{
  for(const mode of ['auth','stale','false-age','future','locked','limit']){let limits=0,rotations=0;
    const authPolicy={requireFreshMfa:async()=>{if(mode==='auth')throw Error('private');
      return freshEvidence(mode==='stale'?{authTime:now-301,ageSeconds:301}
        :mode==='false-age'?{authTime:now-1000,ageSeconds:0}
        :mode==='future'?{authTime:now+31,ageSeconds:0}:{})}};
    const readSubjectState=async()=>({uid:'admin-target',email:'admin@example.invalid',role:'admin',accessLevel:'admin',
      accountState:'active',disabled:false,factorOperationLock:mode==='locked'?{operationId:'x'}:null});
    const rateLimiter={consume:async()=>{limits++;return{allowed:mode!=='limit',remaining:0,resetAt:now+100};}};
    const providerWorkflow={rotateRecoveryCodes:async()=>{rotations++;return{};}};
    const service=invocation.createPrivilegedFactorRecoveryRotationInvocation({authPolicy,readSubjectState,
      rateLimiter,providerWorkflow,now:()=>now});
    await assert.rejects(service.rotateRecoveryCodes({data:{}}),denied);assert.equal(rotations,0);
    assert.equal(limits,mode==='limit'?1:0);
  }
});

test('server-issued capability binds one pending operation and short lifetime',()=>{
  const {op,wrapper}=operation(),valid=capability(op);
  assert.deepEqual(invocation.validatePrivilegedFactorRecoveryCapability(valid,wrapper,()=>now),valid);
  for(const mutate of [value=>value.subjectUid='other',value=>value.action='emergency-recovery',
    value=>value.expiresAt=now+301,value=>value.state='consumed',value=>value.extra=true]){
    const changed=structuredClone(valid);mutate(changed);
    assert.throws(()=>invocation.validatePrivilegedFactorRecoveryCapability(changed,wrapper,()=>now),denied);
  }
});

test('surviving-session policy requires the exact pending subject and an unrevoked Auth session',()=>{
  const {op,wrapper}=operation(),recoveryCapability=capability(op);
  const session={uid:op.subjectUid,email:'admin@example.invalid',authDisabled:false,emailVerified:true,
    profileRole:'admin',profileAccessLevel:'admin',profileAccountState:'factor-recovery-pending',
    profileDisabled:true,authTime:now,tokensValidAfterTime:now-100};
  assert.deepEqual(invocation.authorizePrivilegedFactorSurvivingSession({session,operationWrapper:wrapper,
    recoveryCapability,now:()=>now}),{operationId:op.operationId,requestFingerprint:op.operationId,
    subjectUid:op.subjectUid,action:op.action,capabilityId:recoveryCapability.capabilityId});
  for(const mutate of [value=>value.uid='other',value=>value.authDisabled=true,value=>value.emailVerified=false,
    value=>value.profileAccountState='active',value=>value.authTime=now-101]){const changed={...session};
    mutate(changed);assert.throws(()=>invocation.authorizePrivilegedFactorSurvivingSession({session:changed,
      operationWrapper:wrapper,recoveryCapability,now:()=>now}),denied);}
  const emergency=operation('emergency-recovery');assert.throws(()=>
    invocation.authorizePrivilegedFactorSurvivingSession({session,operationWrapper:emergency.wrapper,
      recoveryCapability:capability(emergency.op),now:()=>now}),denied);
});

test('offline verifier must be current fresh MFA and distinct from the recovery quorum',()=>{
  const {op,wrapper}=operation('emergency-recovery');const verifier=freshEvidence({uid:'office-verifier',role:'office'});
  assert.deepEqual(invocation.authorizePrivilegedFactorOfflineVerifier({verifierEvidence:verifier,
    operationWrapper:wrapper,now:()=>now}),{operationId:op.operationId,requestFingerprint:op.operationId,
    subjectUid:op.subjectUid,action:op.action,kind:'offline-identity',verifierUid:'office-verifier'});
  for(const id of [op.subjectUid,'admin-1','admin-2','pal-recovery-code-v1'])assert.throws(()=>
    invocation.authorizePrivilegedFactorOfflineVerifier({verifierEvidence:{...verifier,uid:id},
      operationWrapper:wrapper,now:()=>now}),denied);
  assert.throws(()=>invocation.authorizePrivilegedFactorOfflineVerifier({verifierEvidence:{...verifier,ageSeconds:301},
    operationWrapper:wrapper,now:()=>now}),denied);
  for(const changed of [{...verifier,authTime:now-1000,ageSeconds:0},
    {...verifier,authTime:now+31,ageSeconds:0},{...verifier,authTime:now-300,ageSeconds:0}])
    assert.throws(()=>invocation.authorizePrivilegedFactorOfflineVerifier({verifierEvidence:changed,
      operationWrapper:wrapper,now:()=>now}),denied);
  for(const valid of [{...verifier,authTime:now-300,ageSeconds:300},
    {...verifier,authTime:now+30,ageSeconds:0}])
    assert.equal(invocation.authorizePrivilegedFactorOfflineVerifier({verifierEvidence:valid,
      operationWrapper:wrapper,now:()=>now}).verifierUid,'office-verifier');
});

test('invocation checkpoint is unwired and exposes no browser recovery start or issuer shortcut',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-invocation.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-invocation|createPrivilegedFactorRecoveryRotationInvocation/);
  assert.doesNotMatch(source,/onCall|onRequest|firebase-admin|firebase-functions|process\.env|defineSecret|console\.|logger\.|proofIssuer|recoveryService/);
  assert.doesNotMatch(source,/startLostFactorRecovery|startEmergencyRecovery|resumeLostFactorRecovery/);
});
