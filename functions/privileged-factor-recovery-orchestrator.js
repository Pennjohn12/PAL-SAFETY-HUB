'use strict';

const {validatePrivilegedFactorRecoveryOperation}=require('./privileged-factor-recovery-proof-issuer');
const {authorizePrivilegedFactorSurvivingSession,authorizePrivilegedFactorOfflineVerifier}=
  require('./privileged-factor-recovery-invocation');
const {validatePrivilegedFactorRecoveryResumeClaim,validatePrivilegedFactorRecoveryResumeJob}=
  require('./privileged-factor-recovery-resume-contract');

const ACTION_KIND=Object.freeze({'lost-factor-recovery':'recovery-code','emergency-recovery':'offline-identity'});
function deny(){const e=new Error('Privileged factor recovery orchestration denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function oid(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function proofId(v){if(typeof v!=='string'||!/^[A-Za-z0-9_-]{22,96}$/.test(v))deny();return v;}
function capability(v){if(typeof v!=='string'||!/^P9C1-[A-Za-z0-9_-]{22}-[A-Za-z0-9_-]{43}$/.test(v))deny();return v;}
function recoveryCode(v){if(typeof v!=='string'||!/^P9R1-[A-Za-z0-9_-]{16}-[A-Za-z0-9_-]{43}$/.test(v))deny();return v;}
function outcome(v,op,kind,verifierUid){exact(v,['operationId','requestFingerprint','subjectUid','action','kind','verifierUid']);
  if(v.operationId!==op.operationId||v.requestFingerprint!==op.operationId||v.subjectUid!==op.subjectUid
    ||v.action!==op.action||v.kind!==kind||uid(v.verifierUid)!==verifierUid)deny();return v;}
function authorization(v,op,expected){exact(v,expected.keys);for(const [name,value] of Object.entries(expected.values))if(v[name]!==value)deny();return v;}
function result(v){exact(v,['status','duplicate']);if(!['ENROLL_NEW_FACTOR_REQUIRED','RECOVERY_QUEUED'].includes(v.status)
  ||typeof v.duplicate!=='boolean')deny();return Object.freeze({status:v.status,duplicate:v.duplicate});}

function createPrivilegedFactorRecoveryOrchestrator({db,accessStore,authPolicy,providerWorkflow,proofIssuer,
  recoveryService,resumeWorker,now=()=>Math.floor(Date.now()/1000)}={}){
  if(!db||typeof db.collection!=='function'||!accessStore||typeof accessStore.verifyCapability!=='function'
    ||!authPolicy||typeof authPolicy.requireSurvivingSession!=='function'||typeof authPolicy.requireOfflineVerifier!=='function'
    ||!providerWorkflow||typeof providerWorkflow.verifyRecoveryCode!=='function'
    ||typeof providerWorkflow.verifyOfflineIdentity!=='function'||!proofIssuer||typeof proofIssuer.issue!=='function'
    ||!recoveryService||typeof recoveryService.recover!=='function'||!resumeWorker||typeof resumeWorker.run!=='function'
    ||typeof now!=='function')deny();
  async function load(id,action){oid(id);const snap=await db.collection('privilegedFactorOperations').doc(id).get();
    if(!snap.exists)deny();const wrapper=snap.data(),op=validatePrivilegedFactorRecoveryOperation(wrapper,id);
    if(op.action!==action)deny();return{wrapper,op};}
  async function issueAndRecover(wrapper,op,providerOutcome,rawCapability){
    const issued=exact(await proofIssuer.issue({operationId:op.operationId,requestFingerprint:op.operationId,
      subjectUid:op.subjectUid,action:op.action,kind:providerOutcome.kind,verifierUid:providerOutcome.verifierUid,
      capability:rawCapability}),['proofId']);proofId(issued.proofId);
    return result(await recoveryService.recover({operationId:op.operationId,subjectUid:op.subjectUid,
      action:op.action,proofId:wrapper.stage==='mechanism-required'?issued.proofId:null}));
  }
  return Object.freeze({
    startLostFactorRecovery:async request=>{try{
      if(!request||typeof request!=='object'||Array.isArray(request))deny();const data=exact(request.data,
        ['operationId','capability','recoveryCode']);const id=oid(data.operationId),rawCapability=capability(data.capability),
        rawCode=recoveryCode(data.recoveryCode),loaded=await load(id,'lost-factor-recovery'),op=loaded.op;
      const verified=exact(await accessStore.verifyCapability({operationId:id,subjectUid:op.subjectUid,
        action:op.action,capability:rawCapability}),['generation','capability']);
      if(!Number.isSafeInteger(verified.generation)||verified.generation<1)deny();
      const session=await authPolicy.requireSurvivingSession(request);
      const allowed=authorizePrivilegedFactorSurvivingSession({session,operationWrapper:loaded.wrapper,
        recoveryCapability:verified.capability,now});
      authorization(allowed,op,{keys:['operationId','requestFingerprint','subjectUid','action','capabilityId'],values:{
        operationId:id,requestFingerprint:id,subjectUid:op.subjectUid,action:op.action,
        capabilityId:verified.capability.capabilityId}});
      const provider=outcome(await providerWorkflow.verifyRecoveryCode({operationId:id,requestFingerprint:id,
        subjectUid:op.subjectUid,action:op.action,recoveryCode:rawCode}),op,'recovery-code','pal-recovery-code-v1');
      return await issueAndRecover(loaded.wrapper,op,provider,rawCapability);
    }catch{deny();}},
    startEmergencyRecovery:async request=>{try{
      if(!request||typeof request!=='object'||Array.isArray(request))deny();const data=exact(request.data,['operationId']),
        id=oid(data.operationId),loaded=await load(id,'emergency-recovery'),op=loaded.op;
      const verifierEvidence=await authPolicy.requireOfflineVerifier(request);
      const allowed=authorizePrivilegedFactorOfflineVerifier({verifierEvidence,operationWrapper:loaded.wrapper,now});
      authorization(allowed,op,{keys:['operationId','requestFingerprint','subjectUid','action','kind','verifierUid'],values:{
        operationId:id,requestFingerprint:id,subjectUid:op.subjectUid,action:op.action,kind:'offline-identity',
        verifierUid:allowed.verifierUid}});
      const provider=outcome(await providerWorkflow.verifyOfflineIdentity({operationId:id,requestFingerprint:id,
        subjectUid:op.subjectUid,action:op.action,authorizedVerifierUid:allowed.verifierUid}),op,
        'offline-identity',allowed.verifierUid);
      return await issueAndRecover(loaded.wrapper,op,provider,null);
    }catch{deny();}},
    runResumeJob:async event=>{try{
      exact(event,['documentId','job','claim']);const claim=validatePrivilegedFactorRecoveryResumeClaim(event.claim),
        job=validatePrivilegedFactorRecoveryResumeJob(event.job,claim);if(event.documentId!==job.operationId)deny();
      const processed=await resumeWorker.run({operationId:job.operationId,subjectUid:job.subjectUid,
        action:job.action});
      if(processed?.status==='IDLE'){exact(processed,['status']);return Object.freeze({status:'IDLE'});}
      exact(processed,['status','leaseId','attempt','result']);if(processed.status!=='PROCESSED'
        ||typeof processed.leaseId!=='string'||!/^[A-Za-z0-9_-]{22}$/.test(processed.leaseId)
        ||!Number.isSafeInteger(processed.attempt)||processed.attempt<1||processed.attempt>5)deny();result(processed.result);
      return Object.freeze({status:'PROCESSED'});
    }catch{deny();}}
  });
}

module.exports={createPrivilegedFactorRecoveryOrchestrator};
