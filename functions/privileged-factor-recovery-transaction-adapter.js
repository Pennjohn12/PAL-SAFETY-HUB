'use strict';

const crypto = require('node:crypto');
const { POLICY_VERSION, derivePrivilegedFactorOperationId } = require('./privileged-factor-recovery-policy');
const { createPrivilegedAuthPolicy } = require('../functions-employee-link/privileged-auth-policy');
const { validatePrivilegedFactorRecoveryIssuance } = require('./privileged-factor-recovery-proof-issuer');
const { RESUME_JOB_SCHEMA, validatePrivilegedFactorRecoveryResumeJob } =
  require('./privileged-factor-recovery-resume-contract');
const {derivePrivilegedFactorRecoverySecurityEventId,createPrivilegedFactorRecoverySecurityEvent,
  validatePrivilegedFactorRecoverySecurityEvent}=
  require('./privileged-factor-recovery-security-event');
const SCHEMA_VERSION = 'P9_FACTOR_RECOVERY_TRANSACTION_V1';
const PROOF_SCHEMA = 'P9_RECOVERY_PROOF_V1';
const RECOVERY_CODE_PROVIDER = 'pal-recovery-code-v1';
const ACTION_KIND = Object.freeze({ 'lost-factor-recovery': 'recovery-code',
  'emergency-recovery': 'offline-identity' });

function deny() { const error = new Error('Privileged factor recovery transaction denied.');
  error.code = 'permission-denied'; throw error; }
function keys(value, expected) { if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== [...expected].sort().join('|')) deny(); return value; }
function uid(value) { if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny(); return value; }
function oid(value) { if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny(); return value; }
function proofId(value) { if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{22,96}$/.test(value)) deny(); return value; }
function factor(value) { keys(value, ['uid', 'factorId']); uid(value.uid);
  if (!['phone', 'totp'].includes(value.factorId)) deny(); return Object.freeze({ ...value }); }
function factors(value) { if (!Array.isArray(value) || value.length < 1 || value.length > 20) deny();
  const result = value.map(factor); if (result.some((item, i) => i && result[i - 1].uid >= item.uid)) deny();
  return Object.freeze(result); }
function sameFactors(left,right){return left.length===right.length&&left.every((item,index)=>
  item.uid===right[index].uid&&item.factorId===right[index].factorId);}
function validVerifier(verifierUid,op){return ACTION_KIND[op.action]==='recovery-code'
  ? verifierUid===RECOVERY_CODE_PROVIDER
  : verifierUid!==RECOVERY_CODE_PROVIDER&&verifierUid!==op.subjectUid&&!op.approverUids.includes(verifierUid);}
function currentTime(now){const value=now();if(!Number.isSafeInteger(value)||value<1)deny();return value;}
function operation(value, id) {
  keys(value, ['policyVersion','operationId','requestFingerprint','idempotencyKey','subjectUid','subjectRole',
    'subjectAccessLevel','action','status','version','oldFactorUid','newFactor','beforeFactors','approverUids',
    'createdBy','createdAt','expiresAt','attempts','maxAttempts','revokeRequired','result']);
  if (value.policyVersion !== POLICY_VERSION || oid(value.operationId) !== id || value.requestFingerprint !== id
      || !Object.hasOwn(ACTION_KIND, value.action) || value.status !== 'pending' || value.result !== null
      || value.subjectAccessLevel !== value.subjectRole || !['admin','office'].includes(value.subjectRole)
      || !/^[A-Za-z0-9_-]{16,96}$/.test(value.idempotencyKey) || !Number.isSafeInteger(value.version)
      || value.version < 1 || !Number.isSafeInteger(value.createdAt)||!Number.isSafeInteger(value.expiresAt)
      || value.expiresAt - value.createdAt !== 900 || !Number.isSafeInteger(value.attempts)
      || value.attempts<1||value.attempts>5||value.maxAttempts !== 5
      || value.revokeRequired !== true || !Array.isArray(value.approverUids) || value.approverUids.length !== 2) deny();
  uid(value.subjectUid);uid(value.createdBy);if(value.oldFactorUid!=='')uid(value.oldFactorUid);
  const newFactor=value.newFactor===null?null:factor(value.newFactor);const approvers = value.approverUids.map(uid);
  if (approvers[0] >= approvers[1] || approvers.includes(value.subjectUid)) deny();
  if(value.createdBy!==approvers[0]||value.oldFactorUid===''||newFactor===null
      ||value.oldFactorUid===newFactor.uid||!value.beforeFactors.some(item=>item?.uid===value.oldFactorUid)
      ||value.beforeFactors.some(item=>item?.uid===newFactor.uid))deny();
  if(derivePrivilegedFactorOperationId({subjectUid:value.subjectUid,subjectRole:value.subjectRole,
    subjectAccessLevel:value.subjectAccessLevel,action:value.action,oldFactorUid:value.oldFactorUid,
    newFactor,beforeFactors:value.beforeFactors,idempotencyKey:value.idempotencyKey})!==value.operationId)deny();
  return Object.freeze({ ...value, approverUids: approvers, beforeFactors: factors(value.beforeFactors) });
}
function wrapper(value, id) { keys(value, ['schemaVersion','operation','stage','confirmedFactors','claimedAttempts']);
  const op = operation(value.operation, id); if (value.schemaVersion !== 'P9_FACTOR_TRANSACTION_V1'
      || !['mechanism-required','proof-consumed','factor-reset-confirmed'].includes(value.stage)
      || value.claimedAttempts !== 0) deny();const confirmed=factors(value.confirmedFactors);
  if(!sameFactors(confirmed,op.beforeFactors))deny();return { ...value, operation: op }; }
function request(value) { keys(value,Object.hasOwn(value??{},'leaseId')?['operationId','subjectUid','action','leaseId']:
  ['operationId','subjectUid','action']); oid(value.operationId); uid(value.subjectUid);
  if (!Object.hasOwn(ACTION_KIND, value.action)) deny();const leaseId=value.leaseId??null;
  if(leaseId!==null&&(typeof leaseId!=='string'||!/^[A-Za-z0-9_-]{22}$/.test(leaseId)))deny();return{...value,leaseId}; }
function proof(value, id) { keys(value, ['schemaVersion','proofId','kind','operationId','requestFingerprint','subjectUid',
    'verifiedAt','expiresAt','verifierUid','state','consumedAt','consumedByOperationId']);
  if (value.schemaVersion !== PROOF_SCHEMA || proofId(value.proofId) !== id
      || oid(value.operationId) !== value.requestFingerprint) deny();
  oid(value.requestFingerprint); uid(value.subjectUid); uid(value.verifierUid);
  if (!['recovery-code','offline-identity'].includes(value.kind) || !Number.isSafeInteger(value.verifiedAt)
      || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= value.verifiedAt
      || value.expiresAt - value.verifiedAt > 300 || !['available','consumed'].includes(value.state)) deny();
  if (value.state === 'available' ? value.consumedAt !== null || value.consumedByOperationId !== null
    : !Number.isSafeInteger(value.consumedAt) || value.consumedByOperationId !== value.operationId) deny();
  return value;
}
function prepareAudit(value, op) { keys(value, ['policyVersion','operationId','requestFingerprint','subjectUid','subjectRole',
  'action','createdBy','approverUids','createdAt']); if (value.policyVersion !== POLICY_VERSION
  || value.operationId !== op.operationId || value.requestFingerprint !== op.operationId || value.subjectUid !== op.subjectUid
  || value.subjectRole !== op.subjectRole || value.action !== op.action || value.createdBy!==op.createdBy
  || value.createdAt !== op.createdAt
  || value.approverUids.join('|') !== op.approverUids.join('|')) deny(); }
function profile(value, op) { if (!value || value.uid !== op.subjectUid || value.role !== op.subjectRole
    || value.accessLevel !== op.subjectRole || value.accountState !== 'factor-recovery-pending' || value.disabled !== true) deny();
  keys(value.factorOperationLock, ['operationId','version']); if (value.factorOperationLock.operationId !== op.operationId
    || value.factorOperationLock.version !== op.version) deny(); }
async function admin(profileValue, auth, approval, op, now) {
  keys(approval, ['operationId','requestFingerprint','subjectUid','action','adminUid','approvedAt','authTime','factorUid','factorId']);
  uid(approval.adminUid);uid(approval.factorUid);
  if(!['phone','totp'].includes(approval.factorId)||!Number.isSafeInteger(approval.approvedAt)
      ||!Number.isSafeInteger(approval.authTime))deny();
  if (approval.operationId !== op.operationId || approval.requestFingerprint !== op.operationId
      || approval.subjectUid !== op.subjectUid || approval.action !== op.action || now - approval.approvedAt > 300
      || now < approval.approvedAt || now - approval.authTime > 300 || now < approval.authTime) deny();
  if(!profileValue||profileValue.uid!==approval.adminUid||profileValue.role!=='admin'
      ||profileValue.accessLevel!=='admin'||profileValue.accountState!=='active'||profileValue.disabled!==false)deny();
  const policy=createPrivilegedAuthPolicy({freshMfaSeconds:300,nowSeconds:()=>now,
    readProfile:async()=>profileValue,authApi:{getUser:async()=>auth}});
  const evidence=await policy.requireAdminAuthority({auth:{uid:approval.adminUid,token:{email:auth?.email,
    email_verified:auth?.emailVerified,auth_time:approval.authTime,iat:approval.authTime,
    firebase:{sign_in_second_factor:approval.factorId,second_factor_identifier:approval.factorUid}}}});
  if(evidence.uid!==approval.adminUid||evidence.factorUid!==approval.factorUid
      ||evidence.factorType!==approval.factorId||evidence.authTime!==approval.authTime)deny();
  const inventory=factors(auth?.multiFactor?.enrolledFactors?.map(item=>({uid:item?.uid,factorId:item?.factorId}))
    .sort((left,right)=>left.uid<right.uid?-1:left.uid>right.uid?1:0));
  if(!inventory.some(item=>item.uid===approval.factorUid&&item.factorId===approval.factorId))deny();
}
function claimRecord(value, op) { keys(value, ['schemaVersion','operationId','requestFingerprint','subjectUid','action','version','proofId',
  'kind','verifierUid','verifiedAt','expiresAt','consumedAt']); if (value.schemaVersion !== SCHEMA_VERSION
  || value.operationId !== op.operationId || value.requestFingerprint !== op.operationId || value.subjectUid !== op.subjectUid
  ||value.action!==op.action||value.version!==op.version||value.kind!==ACTION_KIND[op.action])deny();proofId(value.proofId);uid(value.verifierUid);
  if(!Number.isSafeInteger(value.verifiedAt)||!Number.isSafeInteger(value.expiresAt)
      ||!Number.isSafeInteger(value.consumedAt)||value.verifiedAt<op.createdAt||value.expiresAt>op.expiresAt
      ||value.expiresAt<=value.verifiedAt||value.expiresAt-value.verifiedAt>300
      ||value.consumedAt<value.verifiedAt||value.consumedAt>value.expiresAt
      ||!validVerifier(value.verifierUid,op))return deny();return value; }
function recoveryAudit(value, op, claim) {
  keys(value,['schemaVersion','operationId','requestFingerprint','idempotencyKey','subjectUid','action','approverUids',
    'proofKind','proofId','verifierUid','verifiedAt','proofExpiresAt','consumedAt']);
  if(value.schemaVersion!=='P9_FACTOR_RECOVERY_MECHANISM_V1'||value.operationId!==op.operationId
      ||value.requestFingerprint!==op.operationId||value.idempotencyKey!==op.idempotencyKey
      ||value.subjectUid!==op.subjectUid||value.action!==op.action||!Array.isArray(value.approverUids)
      ||value.approverUids.join('|')!==op.approverUids.join('|')||value.proofKind!==claim.kind
      ||value.proofId!==claim.proofId||value.verifierUid!==claim.verifierUid||value.verifiedAt!==claim.verifiedAt
      ||value.proofExpiresAt!==claim.expiresAt||value.consumedAt!==claim.consumedAt)deny();
  return value;
}
function resumeJob(value,op,claim){const result=validatePrivilegedFactorRecoveryResumeJob(value,claim);
  if(result.operationId!==op.operationId||result.subjectUid!==op.subjectUid||result.action!==op.action)deny();return result;}

function createPrivilegedFactorRecoveryTransactionAdapter({ db, authApi,
  randomBytes = length => crypto.randomBytes(length), now = () => Math.floor(Date.now()/1000) } = {}) {
  if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function'
      || !authApi || typeof authApi.getUser !== 'function'||typeof randomBytes!=='function'||typeof now !== 'function') deny();
  const refs = id => ({ operation: db.collection('privilegedFactorOperations').doc(id),
    prepareAudit: db.collection('privilegedFactorPrepareAudit').doc(id), profile: db.collection('users'),
    issuance: db.collection('privilegedFactorRecoveryProofIssuance').doc(id),
    claim: db.collection('privilegedFactorRecoveryClaims').doc(id), audit: db.collection('privilegedFactorRecoveryAudit').doc(id),
    job: db.collection('privilegedFactorRecoveryResumeJobs').doc(id),events:db.collection('privilegedFactorRecoverySecurityEvents'),
    startEvent:db.collection('privilegedFactorRecoverySecurityEvents').doc(derivePrivilegedFactorRecoverySecurityEventId(
      {eventType:'RECOVERY_STARTED',operationId:id})),
    completeEvent:db.collection('privilegedFactorRecoverySecurityEvents').doc(derivePrivilegedFactorRecoverySecurityEventId(
      {eventType:'RECOVERY_RESET_CONFIRMED',operationId:id})) });
  async function load(value) {
    const req = request(value); const named = refs(req.operationId);
    const first = await db.runTransaction(async tx => { const snap = await tx.get(named.operation);
      if (!snap.exists) deny(); return wrapper(snap.data(), req.operationId).operation.approverUids; });
    const auth = new Map(await Promise.all(first.map(async id => [id, await authApi.getUser(id)])));
    return db.runTransaction(async tx => {
      const [opSnap, paSnap, subjectSnap, issuanceSnap, claimSnap, auditSnap,jobSnap,startEventSnap,completeEventSnap] = await Promise.all([tx.get(named.operation),
        tx.get(named.prepareAudit), tx.get(named.profile.doc(req.subjectUid)),tx.get(named.issuance),
        tx.get(named.claim), tx.get(named.audit),tx.get(named.job),tx.get(named.startEvent),tx.get(named.completeEvent)]);
      if (!opSnap.exists || !paSnap.exists || !subjectSnap.exists||!issuanceSnap.exists) deny();
      const wrap = wrapper(opSnap.data(), req.operationId);
      const op=wrap.operation,current=currentTime(now);
      if(op.subjectUid!==req.subjectUid||op.action!==req.action||current>op.expiresAt)deny();
      prepareAudit(paSnap.data(), op); profile(subjectSnap.data(), op);
      const issued=validatePrivilegedFactorRecoveryIssuance(issuanceSnap.data(),op);
      for (const adminUid of op.approverUids) { const [p,a] = await Promise.all([tx.get(named.profile.doc(adminUid)),
        tx.get(db.collection('privilegedFactorApprovals').doc(`${op.operationId}_${adminUid}`))]);
        if (!p.exists || !a.exists) deny();await admin(p.data(),auth.get(adminUid),a.data(),op,current); }
      let claimed = null,job=null; if (wrap.stage !== 'mechanism-required') {
        if (!claimSnap.exists || !auditSnap.exists) deny(); claimed = claimRecord(claimSnap.data(), op);
        recoveryAudit(auditSnap.data(),op,claimed);if(!jobSnap.exists)deny();job=resumeJob(jobSnap.data(),op,claimed);
        if(!startEventSnap.exists)deny();validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{
          eventType:'RECOVERY_STARTED',operationId:op.operationId,subjectUid:op.subjectUid,action:op.action,createdAt:claimed.consumedAt});
        if(wrap.stage==='proof-consumed'&&job.status==='complete'||wrap.stage==='factor-reset-confirmed'&&job.status!=='complete')deny();
        if(wrap.stage==='factor-reset-confirmed'){if(!completeEventSnap.exists)deny();validatePrivilegedFactorRecoverySecurityEvent(
          completeEventSnap.data(),{eventType:'RECOVERY_RESET_CONFIRMED',operationId:op.operationId,subjectUid:op.subjectUid,
            action:op.action,createdAt:job.completedAt});}else if(completeEventSnap.exists)deny();
        if(req.leaseId!==null&&(wrap.stage==='factor-reset-confirmed'||job.status!=='leased'||job.leaseId!==req.leaseId
            ||current>job.leaseExpiresAt))deny();
        validatePrivilegedFactorRecoveryIssuance(issued,op,claimed);
        const storedProofSnap = await tx.get(db.collection('privilegedFactorRecoveryProofs').doc(claimed.proofId));
        if (!storedProofSnap.exists) deny(); const stored = proof(storedProofSnap.data(), claimed.proofId);
        if (stored.state !== 'consumed' || stored.operationId !== op.operationId || stored.subjectUid !== op.subjectUid
            ||stored.proofId!==claimed.proofId||stored.requestFingerprint!==claimed.requestFingerprint
            ||stored.kind!==claimed.kind||stored.verifierUid!==claimed.verifierUid
            ||stored.verifiedAt!==claimed.verifiedAt||stored.expiresAt!==claimed.expiresAt
            ||stored.consumedAt!==claimed.consumedAt)deny();
      } else if (claimSnap.exists || auditSnap.exists || jobSnap.exists||startEventSnap.exists||completeEventSnap.exists) deny();
      return { op, wrap, claimed, job, executionLeaseId:req.leaseId };
    });
  }
  const context = state => Object.freeze({ kind:'recovery', status:'pending', action:state.op.action,
    operationId:state.op.operationId, requestFingerprint:state.op.operationId, subjectUid:state.op.subjectUid,
    subjectRole:state.op.subjectRole, stage:state.wrap.stage, version:state.op.version,
    idempotencyKey:state.op.idempotencyKey, createdAt:state.op.createdAt, expiresAt:state.op.expiresAt,
    approverUids:state.op.approverUids, beforeFactors:state.op.beforeFactors,
    lock:{operationId:state.op.operationId,version:state.op.version}, proofClaim:{operationId:state.op.operationId,
      version:state.op.version, expectedState:state.claimed?'consumed':'available', nextState:'consumed',
      claimedProofId:state.claimed?.proofId??null, consumedAt:state.claimed?.consumedAt??null},
    claimedProof:state.claimed?{proofId:state.claimed.proofId,kind:state.claimed.kind,operationId:state.claimed.operationId,
      requestFingerprint:state.claimed.requestFingerprint,subjectUid:state.claimed.subjectUid,verifiedAt:state.claimed.verifiedAt,
      expiresAt:state.claimed.expiresAt,verifierUid:state.claimed.verifierUid}:null,
    executionLeaseId:state.executionLeaseId,executionStage:state.job?.executionStage??null });
  async function prepare(value) { return context(await load(value)); }
  async function claimProof(ctx, claim, auditValue) {
    const state = await load({ operationId:ctx.operationId, subjectUid:ctx.subjectUid, action:ctx.action,
      leaseId:ctx.executionLeaseId });
    keys(claim,['operationId','version','expectedState','nextState','claimedProofId','consumedAt']);
    if(claim.operationId!==ctx.operationId||claim.version!==ctx.version||state.op.version!==ctx.version
        ||claim.nextState!=='consumed')deny();
    const named=refs(ctx.operationId);if(state.claimed){
      if(ctx.stage!==state.wrap.stage||ctx.stage!=='proof-consumed'||claim.expectedState!=='consumed'||claim.claimedProofId!==state.claimed.proofId
          ||claim.consumedAt!==state.claimed.consumedAt)return false;
      recoveryAudit({...auditValue,consumedAt:state.claimed.consumedAt},state.op,state.claimed);return true;
    }
    if(ctx.stage!=='mechanism-required'||claim.expectedState!=='available'||claim.claimedProofId!==null
        ||claim.consumedAt!==null)return false;
    const requestedProofId=proofId(auditValue?.proofId);
    const adminAuth=new Map(await Promise.all(ctx.approverUids.map(async id=>[id,await authApi.getUser(id)])));
    return db.runTransaction(async tx => { const [opSnap,proofSnap,issuanceSnap,claimSnap,auditSnap,jobSnap,paSnap,subjectSnap,startEventSnap] = await Promise.all([
      tx.get(named.operation),tx.get(db.collection('privilegedFactorRecoveryProofs').doc(requestedProofId)),
      tx.get(named.issuance),tx.get(named.claim),tx.get(named.audit),tx.get(named.job),tx.get(named.prepareAudit),
      tx.get(named.profile.doc(ctx.subjectUid)),tx.get(named.startEvent)]);
      if (!opSnap.exists||!proofSnap.exists||!issuanceSnap.exists||claimSnap.exists||auditSnap.exists||jobSnap.exists
          ||!paSnap.exists||!subjectSnap.exists||startEventSnap.exists)return false;
      const wrap=wrapper(opSnap.data(),ctx.operationId),stored=proof(proofSnap.data(),requestedProofId),current=currentTime(now);
      prepareAudit(paSnap.data(),wrap.operation);profile(subjectSnap.data(),wrap.operation);
      validatePrivilegedFactorRecoveryIssuance(issuanceSnap.data(),wrap.operation,stored);
      for(const adminUid of wrap.operation.approverUids){const [p,a]=await Promise.all([tx.get(named.profile.doc(adminUid)),
        tx.get(db.collection('privilegedFactorApprovals').doc(`${ctx.operationId}_${adminUid}`))]);
        if(!p.exists||!a.exists)return false;await admin(p.data(),adminAuth.get(adminUid),a.data(),wrap.operation,current);}
      if (wrap.operation.version!==ctx.version||claim.version!==wrap.operation.version
          ||wrap.stage!=='mechanism-required'||stored.state!=='available'||stored.operationId!==ctx.operationId
          ||stored.requestFingerprint!==ctx.requestFingerprint||stored.subjectUid!==ctx.subjectUid
          ||stored.kind!==ACTION_KIND[ctx.action]||stored.verifiedAt<wrap.operation.createdAt
          ||stored.expiresAt>wrap.operation.expiresAt||!validVerifier(stored.verifierUid,wrap.operation)
          ||current<stored.verifiedAt||current>stored.expiresAt) return false;
      const record={schemaVersion:SCHEMA_VERSION,operationId:ctx.operationId,requestFingerprint:ctx.requestFingerprint,
        version:ctx.version,
        subjectUid:ctx.subjectUid,action:ctx.action,proofId:stored.proofId,kind:stored.kind,verifierUid:stored.verifierUid,
        verifiedAt:stored.verifiedAt,expiresAt:stored.expiresAt,consumedAt:current};
      recoveryAudit({...auditValue,consumedAt:current},wrap.operation,record);
      tx.update(db.collection('privilegedFactorRecoveryProofs').doc(stored.proofId),{state:'consumed',consumedAt:current,
        consumedByOperationId:ctx.operationId}); tx.create(named.claim,record); tx.create(named.audit,{...auditValue,consumedAt:current});
      tx.create(named.job,{schemaVersion:RESUME_JOB_SCHEMA,jobId:ctx.operationId,operationId:ctx.operationId,
        requestFingerprint:ctx.requestFingerprint,subjectUid:ctx.subjectUid,action:ctx.action,proofId:stored.proofId,
        status:'pending',executionStage:'claimed',attempts:0,maxAttempts:5,leaseId:null,leaseExpiresAt:null,
        createdAt:current,updatedAt:current,completedAt:null});
      tx.create(named.startEvent,createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',
        operationId:ctx.operationId,subjectUid:ctx.subjectUid,action:ctx.action,createdAt:current}));
      tx.update(named.operation,{stage:'proof-consumed'}); return true; });
  }
  async function acquireExecutionLease(ctx){if(ctx.stage==='factor-reset-confirmed')return null;
    if(ctx.executionLeaseId!==null)return ctx.executionLeaseId;const bytes=randomBytes(16);
    if(!(bytes instanceof Uint8Array)||bytes.byteLength!==16)deny();const leaseId=Buffer.from(bytes).toString('base64url'),named=refs(ctx.operationId);
    return db.runTransaction(async tx=>{const [opSnap,claimSnap,jobSnap,startEventSnap]=await Promise.all([
      tx.get(named.operation),tx.get(named.claim),tx.get(named.job),tx.get(named.startEvent)]);const current=currentTime(now);
      if(!opSnap.exists||!claimSnap.exists||!jobSnap.exists||!startEventSnap.exists)return null;const wrap=wrapper(opSnap.data(),ctx.operationId);
      if(wrap.stage!=='proof-consumed')return null;const storedClaim=claimRecord(claimSnap.data(),wrap.operation),
        job=resumeJob(jobSnap.data(),wrap.operation,storedClaim);validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{
          eventType:'RECOVERY_STARTED',operationId:ctx.operationId,subjectUid:ctx.subjectUid,action:ctx.action,
          createdAt:storedClaim.consumedAt});if(job.status==='complete'||job.attempts>=job.maxAttempts
          ||job.status==='leased'&&(current<=job.leaseExpiresAt||job.executionStage!=='claimed'))return null;const attempts=job.attempts+1;
      tx.update(named.job,{status:'leased',attempts,leaseId,leaseExpiresAt:current+60,updatedAt:current});return leaseId;});}
  async function validateExecutionLease(ctx,leaseId){if(typeof leaseId!=='string'||!/^[A-Za-z0-9_-]{22}$/.test(leaseId))return false;
    const named=refs(ctx.operationId);return db.runTransaction(async tx=>{const [opSnap,claimSnap,jobSnap,startEventSnap]=await Promise.all([
      tx.get(named.operation),tx.get(named.claim),tx.get(named.job),tx.get(named.startEvent)]),current=currentTime(now);
      if(!opSnap.exists||!claimSnap.exists||!jobSnap.exists||!startEventSnap.exists)return false;const wrap=wrapper(opSnap.data(),ctx.operationId);
      if(wrap.stage!=='proof-consumed')return false;const storedClaim=claimRecord(claimSnap.data(),wrap.operation),job=resumeJob(jobSnap.data(),wrap.operation,storedClaim);
      validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{eventType:'RECOVERY_STARTED',operationId:ctx.operationId,
        subjectUid:ctx.subjectUid,action:ctx.action,createdAt:storedClaim.consumedAt});
      return job.status==='leased'&&job.leaseId===leaseId&&current<=job.leaseExpiresAt;});}
  async function advanceExecutionStage(ctx,leaseId,expected,next){
    if(!['claimed','pre-revoke','clear','post-revoke','verify'].includes(expected)
      ||!['pre-revoke','clear','post-revoke','verify'].includes(next))return false;
    const order=['claimed','pre-revoke','clear','post-revoke','verify'];if(order.indexOf(next)!==order.indexOf(expected)+1)return false;
    const named=refs(ctx.operationId);return db.runTransaction(async tx=>{const [opSnap,claimSnap,jobSnap,startEventSnap]=await Promise.all([
      tx.get(named.operation),tx.get(named.claim),tx.get(named.job),tx.get(named.startEvent)]),current=currentTime(now);
      if(!opSnap.exists||!claimSnap.exists||!jobSnap.exists||!startEventSnap.exists)return false;const wrap=wrapper(opSnap.data(),ctx.operationId);
      if(wrap.stage!=='proof-consumed')return false;const storedClaim=claimRecord(claimSnap.data(),wrap.operation),job=resumeJob(jobSnap.data(),wrap.operation,storedClaim);
      validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{eventType:'RECOVERY_STARTED',operationId:ctx.operationId,
        subjectUid:ctx.subjectUid,action:ctx.action,createdAt:storedClaim.consumedAt});
      if(job.status!=='leased'||job.leaseId!==leaseId||current>job.leaseExpiresAt||job.executionStage!==expected)return false;
      tx.update(named.job,{executionStage:next,updatedAt:current});return true;});}
  async function confirmFactorReset(ctx,_audit,leaseId) { const named=refs(ctx.operationId); return db.runTransaction(async tx=>{
    const [opSnap,issuanceSnap,claimSnap,auditSnap,jobSnap,profileSnap,startEventSnap,completeEventSnap]=await Promise.all([tx.get(named.operation),
      tx.get(named.issuance),tx.get(named.claim),tx.get(named.audit),tx.get(named.job),tx.get(named.profile.doc(ctx.subjectUid)),
      tx.get(named.startEvent),tx.get(named.completeEvent)]);
    if(!opSnap.exists||!issuanceSnap.exists||!claimSnap.exists||!auditSnap.exists||!jobSnap.exists||!profileSnap.exists||!startEventSnap.exists)return false;
    const wrap=wrapper(opSnap.data(),ctx.operationId); profile(profileSnap.data(),wrap.operation);
    const storedClaim=claimRecord(claimSnap.data(),wrap.operation);recoveryAudit(auditSnap.data(),wrap.operation,storedClaim);
    const job=resumeJob(jobSnap.data(),wrap.operation,storedClaim);
    validatePrivilegedFactorRecoverySecurityEvent(startEventSnap.data(),{eventType:'RECOVERY_STARTED',operationId:ctx.operationId,
      subjectUid:ctx.subjectUid,action:ctx.action,createdAt:storedClaim.consumedAt});
    validatePrivilegedFactorRecoveryIssuance(issuanceSnap.data(),wrap.operation,storedClaim);
    const proofSnap=await tx.get(db.collection('privilegedFactorRecoveryProofs').doc(storedClaim.proofId));
    if(!proofSnap.exists)return false;const stored=proof(proofSnap.data(),storedClaim.proofId);
    if(stored.state!=='consumed'||stored.operationId!==storedClaim.operationId
        ||stored.requestFingerprint!==storedClaim.requestFingerprint||stored.subjectUid!==storedClaim.subjectUid
        ||stored.kind!==storedClaim.kind||stored.verifierUid!==storedClaim.verifierUid
        ||stored.verifiedAt!==storedClaim.verifiedAt||stored.expiresAt!==storedClaim.expiresAt
        ||stored.consumedAt!==storedClaim.consumedAt)return false;
    if(wrap.stage==='factor-reset-confirmed'){if(!completeEventSnap.exists)return false;validatePrivilegedFactorRecoverySecurityEvent(
      completeEventSnap.data(),{eventType:'RECOVERY_RESET_CONFIRMED',operationId:ctx.operationId,subjectUid:ctx.subjectUid,
        action:ctx.action,createdAt:job.completedAt});return job.status==='complete'&&leaseId===null;}
    if(completeEventSnap.exists)return false;
    const current=currentTime(now);if(wrap.stage!=='proof-consumed'||job.status!=='leased'||job.executionStage!=='verify'||job.leaseId!==leaseId
      ||current>job.leaseExpiresAt)return false;tx.update(named.job,{status:'complete',leaseId:null,leaseExpiresAt:null,
      executionStage:'complete',updatedAt:current,completedAt:current});tx.update(named.operation,{stage:'factor-reset-confirmed'});
    tx.create(named.completeEvent,createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_RESET_CONFIRMED',
      operationId:ctx.operationId,subjectUid:ctx.subjectUid,action:ctx.action,createdAt:current}));return true; }); }
  const safe=fn=>async(...args)=>{try{return await fn(...args);}catch{deny();}};
  return Object.freeze({prepare:safe(prepare),claimProof:safe(claimProof),acquireExecutionLease:safe(acquireExecutionLease),
    validateExecutionLease:safe(validateExecutionLease),advanceExecutionStage:safe(advanceExecutionStage),
    confirmFactorReset:safe(confirmFactorReset)});
}
module.exports={SCHEMA_VERSION,PROOF_SCHEMA,RESUME_JOB_SCHEMA,createPrivilegedFactorRecoveryTransactionAdapter};
