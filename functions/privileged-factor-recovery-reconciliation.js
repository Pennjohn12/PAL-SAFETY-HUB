'use strict';

const {validatePrivilegedFactorRecoveryOperation,validatePrivilegedFactorRecoveryIssuance}=
  require('./privileged-factor-recovery-proof-issuer');
const {validatePrivilegedFactorRecoveryResumeClaim,validatePrivilegedFactorRecoveryResumeJob}=
  require('./privileged-factor-recovery-resume-contract');
const {derivePrivilegedFactorRecoverySecurityEventId,validatePrivilegedFactorRecoverySecurityEvent}=
  require('./privileged-factor-recovery-security-event');

function deny(){const e=new Error('Privileged factor recovery reconciliation denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function oid(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function proof(v,claim){exact(v,['schemaVersion','proofId','kind','operationId','requestFingerprint','subjectUid',
  'verifiedAt','expiresAt','verifierUid','state','consumedAt','consumedByOperationId']);
  if(v.schemaVersion!=='P9_RECOVERY_PROOF_V1'||v.state!=='consumed'||v.consumedByOperationId!==claim.operationId
    ||v.consumedAt!==claim.consumedAt)deny();for(const name of ['proofId','kind','operationId','requestFingerprint',
      'subjectUid','verifiedAt','expiresAt','verifierUid'])if(v[name]!==claim[name])deny();return v;}
function audit(v,op,claim){exact(v,['schemaVersion','operationId','requestFingerprint','idempotencyKey','subjectUid',
  'action','approverUids','proofKind','proofId','verifierUid','verifiedAt','proofExpiresAt','consumedAt']);
  if(v.schemaVersion!=='P9_FACTOR_RECOVERY_MECHANISM_V1'||v.operationId!==op.operationId
    ||v.requestFingerprint!==op.operationId||v.idempotencyKey!==op.idempotencyKey||v.subjectUid!==op.subjectUid
    ||v.action!==op.action||!Array.isArray(v.approverUids)||v.approverUids.join('|')!==op.approverUids.join('|')
    ||v.proofKind!==claim.kind||v.proofId!==claim.proofId||v.verifierUid!==claim.verifierUid
    ||v.verifiedAt!==claim.verifiedAt||v.proofExpiresAt!==claim.expiresAt||v.consumedAt!==claim.consumedAt)deny();return v;}
function authState(v,subjectUid){if(!v||typeof v!=='object'||uid(v.uid)!==subjectUid||typeof v.disabled!=='boolean'
    ||!Number.isSafeInteger(v.tokensValidAfterTime)||v.tokensValidAfterTime<0||!v.multiFactor
    ||!Array.isArray(v.multiFactor.enrolledFactors))deny();
  const factors=v.multiFactor.enrolledFactors.map(x=>{if(!x||typeof x!=='object'||uid(x.uid)!==x.uid
    ||!['phone','totp'].includes(x.factorId))deny();return{uid:x.uid,factorId:x.factorId};})
    .sort((a,b)=>a.uid<b.uid?-1:a.uid>b.uid?1:0);
  if(factors.some((x,i)=>i&&factors[i-1].uid===x.uid))deny();return{disabled:v.disabled,factorCount:factors.length};}

function createPrivilegedFactorRecoveryReconciliationObserver({db,authApi,now=()=>Math.floor(Date.now()/1000)}={}){
  if(!db||typeof db.collection!=='function'||!authApi||typeof authApi.getUser!=='function'||typeof now!=='function')deny();
  return Object.freeze({observe:async input=>{try{exact(input,['operationId']);const id=oid(input.operationId),refs={
    operation:db.collection('privilegedFactorOperations').doc(id),claim:db.collection('privilegedFactorRecoveryClaims').doc(id),
    job:db.collection('privilegedFactorRecoveryResumeJobs').doc(id),audit:db.collection('privilegedFactorRecoveryAudit').doc(id),
    issuance:db.collection('privilegedFactorRecoveryProofIssuance').doc(id),
    startEvent:db.collection('privilegedFactorRecoverySecurityEvents').doc(derivePrivilegedFactorRecoverySecurityEventId(
      {eventType:'RECOVERY_STARTED',operationId:id})),completeEvent:db.collection('privilegedFactorRecoverySecurityEvents').doc(
      derivePrivilegedFactorRecoverySecurityEventId({eventType:'RECOVERY_RESET_CONFIRMED',operationId:id}))};
    const [opSnap,claimSnap,jobSnap,auditSnap,issuanceSnap,startEventSnap,completeEventSnap]=await Promise.all([refs.operation.get(),refs.claim.get(),
      refs.job.get(),refs.audit.get(),refs.issuance.get(),refs.startEvent.get(),refs.completeEvent.get()]);
    if([opSnap,claimSnap,jobSnap,auditSnap,issuanceSnap,startEventSnap].some(x=>!x.exists))deny();
    const wrapper=opSnap.data(),op=validatePrivilegedFactorRecoveryOperation(wrapper,id),
      claim=validatePrivilegedFactorRecoveryResumeClaim(claimSnap.data()),job=validatePrivilegedFactorRecoveryResumeJob(jobSnap.data(),claim);
    if(claim.operationId!==op.operationId||claim.subjectUid!==op.subjectUid||claim.action!==op.action
      ||claim.version!==op.version)deny();audit(auditSnap.data(),op,claim);validatePrivilegedFactorRecoveryIssuance(issuanceSnap.data(),op,claim);
    if(wrapper.stage==='mechanism-required'||(wrapper.stage==='factor-reset-confirmed')!==(job.status==='complete'))deny();
    validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{eventType:'RECOVERY_STARTED',operationId:id,
      subjectUid:op.subjectUid,action:op.action,createdAt:claim.consumedAt});
    if(job.status==='complete'){if(!completeEventSnap.exists)deny();validatePrivilegedFactorRecoverySecurityEvent(completeEventSnap.data(),{
      eventType:'RECOVERY_RESET_CONFIRMED',operationId:id,subjectUid:op.subjectUid,action:op.action,createdAt:job.completedAt});}
    else if(completeEventSnap.exists)deny();
    const proofSnap=await db.collection('privilegedFactorRecoveryProofs').doc(claim.proofId).get();if(!proofSnap.exists)deny();
    proof(proofSnap.data(),claim);const auth=authState(await authApi.getUser(op.subjectUid),op.subjectUid),current=now();
    if(!Number.isSafeInteger(current)||current<1)deny();let classification;
    if(job.status==='complete')classification=auth.factorCount===0?'COMPLETE_CONFIRMED':'INCONSISTENT_COMPLETE';
    else if(job.executionStage==='claimed')classification=job.status==='pending'||current>job.leaseExpiresAt
      ?'RETRYABLE_BEFORE_AUTH':'IN_PROGRESS_BEFORE_AUTH';
    else if(current<=job.leaseExpiresAt)classification='AUTH_EXECUTION_IN_PROGRESS';
    else classification=auth.factorCount===0?'MANUAL_RECONCILIATION_FACTORS_CLEARED':'MANUAL_RECONCILIATION_FACTORS_PRESENT';
    return Object.freeze({classification});
  }catch{deny();}}});
}

module.exports={createPrivilegedFactorRecoveryReconciliationObserver};
