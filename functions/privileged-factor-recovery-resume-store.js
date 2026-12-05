'use strict';

const {RESUME_JOB_SCHEMA,validatePrivilegedFactorRecoveryResumeClaim,
  validatePrivilegedFactorRecoveryResumeJob}=require('./privileged-factor-recovery-resume-contract');
const {derivePrivilegedFactorRecoverySecurityEventId,validatePrivilegedFactorRecoverySecurityEvent}=
  require('./privileged-factor-recovery-security-event');
function deny(){const e=new Error('Privileged factor recovery resume denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function oid(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function request(v){exact(v,['operationId','subjectUid','action']);oid(v.operationId);uid(v.subjectUid);if(!['lost-factor-recovery','emergency-recovery'].includes(v.action))deny();return v;}
function createPrivilegedFactorRecoveryResumeStore({db,randomBytes,now=()=>Math.floor(Date.now()/1000),leaseSeconds=60}={}){
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||typeof randomBytes!=='function'
    ||typeof now!=='function'||!Number.isSafeInteger(leaseSeconds)||leaseSeconds<15||leaseSeconds>300)deny();
  return Object.freeze({lease:async value=>{try{const req=request(value),bytes=randomBytes(16);if(!(bytes instanceof Uint8Array)||bytes.byteLength!==16)deny();
    const leaseId=Buffer.from(bytes).toString('base64url'),ref=db.collection('privilegedFactorRecoveryResumeJobs').doc(req.operationId),
      claimRef=db.collection('privilegedFactorRecoveryClaims').doc(req.operationId),eventRef=
      db.collection('privilegedFactorRecoverySecurityEvents').doc(derivePrivilegedFactorRecoverySecurityEventId(
        {eventType:'RECOVERY_STARTED',operationId:req.operationId}));
    return await db.runTransaction(async tx=>{const [snap,claimSnap,eventSnap]=await Promise.all([tx.get(ref),tx.get(claimRef),
      tx.get(eventRef)]),current=epoch(now());if(!snap.exists||!claimSnap.exists||!eventSnap.exists)deny();
      const claim=validatePrivilegedFactorRecoveryResumeClaim(claimSnap.data());
      if(claim.operationId!==req.operationId||claim.subjectUid!==req.subjectUid||claim.action!==req.action)deny();
      validatePrivilegedFactorRecoverySecurityEvent(eventSnap.data(),{eventType:'RECOVERY_STARTED',operationId:req.operationId,
        subjectUid:req.subjectUid,action:req.action,createdAt:claim.consumedAt});
      const stored=validatePrivilegedFactorRecoveryResumeJob(snap.data(),claim);
      if(stored.status==='complete'||stored.attempts>=stored.maxAttempts)return null;
      if(stored.status==='leased'&&(current<=stored.leaseExpiresAt||stored.executionStage!=='claimed'))return null;
      const attempts=stored.attempts+1;tx.update(ref,{status:'leased',attempts,leaseId,leaseExpiresAt:current+leaseSeconds,updatedAt:current});
      return Object.freeze({leaseId,attempt:attempts,request:Object.freeze({operationId:req.operationId,subjectUid:req.subjectUid,
        action:req.action,proofId:null,leaseId})});});
  }catch{deny();}}});}
function createPrivilegedFactorRecoveryResumeWorker({store,recoveryService}={}){if(!store||typeof store.lease!=='function'||!recoveryService||typeof recoveryService.recover!=='function')deny();
  return Object.freeze({run:async requestValue=>{try{const leased=await store.lease(requestValue);if(leased===null)return Object.freeze({status:'IDLE'});
    const result=await recoveryService.recover(leased.request);return Object.freeze({status:'PROCESSED',leaseId:leased.leaseId,attempt:leased.attempt,result});}catch{deny();}}});}
module.exports={RESUME_JOB_SCHEMA,createPrivilegedFactorRecoveryResumeStore,createPrivilegedFactorRecoveryResumeWorker};
