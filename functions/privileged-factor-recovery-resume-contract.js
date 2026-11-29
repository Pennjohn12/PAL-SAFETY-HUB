'use strict';

const RESUME_JOB_SCHEMA='P9_FACTOR_RECOVERY_RESUME_JOB_V1';
const CLAIM_SCHEMA='P9_FACTOR_RECOVERY_TRANSACTION_V1';
function deny(){const e=new Error('Privileged factor recovery resume contract denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function oid(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function proofId(v){if(typeof v!=='string'||!/^[A-Za-z0-9_-]{22,96}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function action(v){if(!['lost-factor-recovery','emergency-recovery'].includes(v))deny();return v;}
function validatePrivilegedFactorRecoveryResumeClaim(v){
  exact(v,['schemaVersion','operationId','requestFingerprint','subjectUid','action','version','proofId','kind',
    'verifierUid','verifiedAt','expiresAt','consumedAt']);
  if(v.schemaVersion!==CLAIM_SCHEMA||oid(v.operationId)!==v.requestFingerprint||uid(v.subjectUid)!==v.subjectUid
    ||action(v.action)!==v.action||!Number.isSafeInteger(v.version)||v.version<1||proofId(v.proofId)!==v.proofId
    ||v.kind!==(v.action==='lost-factor-recovery'?'recovery-code':'offline-identity')||uid(v.verifierUid)!==v.verifierUid)deny();
  epoch(v.verifiedAt);epoch(v.expiresAt);epoch(v.consumedAt);
  if(v.expiresAt<=v.verifiedAt||v.expiresAt-v.verifiedAt>300||v.consumedAt<v.verifiedAt||v.consumedAt>v.expiresAt)deny();
  return Object.freeze({...v});
}
function validatePrivilegedFactorRecoveryResumeJob(v,claimValue){
  const claim=validatePrivilegedFactorRecoveryResumeClaim(claimValue);
  exact(v,['schemaVersion','jobId','operationId','requestFingerprint','subjectUid','action','proofId','status',
    'executionStage','attempts','maxAttempts','leaseId','leaseExpiresAt','createdAt','updatedAt','completedAt']);
  if(v.schemaVersion!==RESUME_JOB_SCHEMA||v.jobId!==claim.operationId||v.operationId!==claim.operationId
    ||v.requestFingerprint!==claim.requestFingerprint||v.subjectUid!==claim.subjectUid||v.action!==claim.action
    ||v.proofId!==claim.proofId||!['pending','leased','complete'].includes(v.status)
    ||!['claimed','pre-revoke','clear','post-revoke','verify','complete'].includes(v.executionStage)
    ||!Number.isSafeInteger(v.attempts)||v.attempts<0||v.attempts>5||v.maxAttempts!==5
    ||!Number.isSafeInteger(v.createdAt)||!Number.isSafeInteger(v.updatedAt)||v.createdAt!==claim.consumedAt
    ||v.updatedAt<v.createdAt)deny();
  if(v.status==='pending'){
    if(v.executionStage!=='claimed'||v.attempts!==0||v.updatedAt!==v.createdAt||v.leaseId!==null
      ||v.leaseExpiresAt!==null||v.completedAt!==null)deny();
  }else if(v.status==='leased'){
    if(v.executionStage==='complete'||v.attempts<1||typeof v.leaseId!=='string'||!/^[A-Za-z0-9_-]{22}$/.test(v.leaseId)
      ||!Number.isSafeInteger(v.leaseExpiresAt)||v.leaseExpiresAt<=v.updatedAt||v.leaseExpiresAt-v.updatedAt>300
      ||v.completedAt!==null)deny();
  }else if(v.executionStage!=='complete'||v.attempts<1||v.leaseId!==null||v.leaseExpiresAt!==null
    ||!Number.isSafeInteger(v.completedAt)||v.completedAt<v.createdAt||v.updatedAt!==v.completedAt)deny();
  return Object.freeze({...v});
}

module.exports={RESUME_JOB_SCHEMA,CLAIM_SCHEMA,validatePrivilegedFactorRecoveryResumeClaim,
  validatePrivilegedFactorRecoveryResumeJob};
