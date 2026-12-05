'use strict';

const RECOVERY_CODE_PROVIDER = 'pal-recovery-code-v1';
const ACTION_KIND = Object.freeze({
  'lost-factor-recovery': 'recovery-code',
  'emergency-recovery': 'offline-identity'
});

function deny() {
  const error = new Error('Privileged factor recovery mechanism denied.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny();
  return value;
}
function uid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny();
  return value;
}
function id(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function factor(value) {
  exactKeys(value, ['uid', 'factorId']);
  uid(value.uid);
  if (!['phone', 'totp'].includes(value.factorId)) deny();
  return Object.freeze({ uid: value.uid, factorId: value.factorId });
}
function factors(values, allowEmpty = false) {
  if (!Array.isArray(values) || values.length > 20 || (!allowEmpty && values.length < 1)) deny();
  const result = values.map(factor).sort((left, right) => left.uid < right.uid ? -1 : left.uid > right.uid ? 1 : 0);
  if (result.some((item, index) => index > 0 && result[index - 1].uid === item.uid)) deny();
  return Object.freeze(result);
}
function sameFactors(left, right) {
  return left.length === right.length && left.every((item, index) =>
    item.uid === right[index].uid && item.factorId === right[index].factorId);
}
function exactUser(value, subjectUid) {
  if (!value || value.uid !== subjectUid || value.disabled !== false || value.emailVerified !== true) deny();
  return factors(value.multiFactor?.enrolledFactors?.map(item =>
    ({ uid: item?.uid, factorId: item?.factorId })), true);
}
function exactContext(value) {
  exactKeys(value, ['kind', 'status', 'action', 'operationId', 'requestFingerprint', 'subjectUid',
    'subjectRole', 'stage', 'version', 'idempotencyKey', 'createdAt', 'expiresAt', 'approverUids',
    'beforeFactors', 'lock', 'proofClaim', 'claimedProof', 'executionLeaseId','executionStage']);
  if (value.kind !== 'recovery' || value.status !== 'pending' || !Object.hasOwn(ACTION_KIND, value.action)
      || id(value.operationId) !== value.requestFingerprint || !['admin', 'office'].includes(value.subjectRole)
      || !['mechanism-required', 'proof-consumed','factor-reset-confirmed'].includes(value.stage)
      || !Number.isSafeInteger(value.version) || value.version < 1
      || typeof value.idempotencyKey !== 'string' || !/^[A-Za-z0-9:_-]{16,96}$/.test(value.idempotencyKey)
      || !Number.isSafeInteger(value.createdAt) || value.createdAt < 1
      || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= value.createdAt
      || !Array.isArray(value.approverUids) || value.approverUids.length !== 2) deny();
  uid(value.subjectUid);
  const beforeFactors = factors(value.beforeFactors);
  const approvers = value.approverUids.map(uid);
  if (approvers[0] >= approvers[1] || approvers.includes(value.subjectUid)) deny();
  exactKeys(value.lock, ['operationId', 'version']);
  exactKeys(value.proofClaim,
    ['operationId', 'version', 'expectedState', 'nextState', 'claimedProofId', 'consumedAt']);
  if (value.lock.operationId !== value.operationId || value.lock.version !== value.version
      || value.proofClaim.operationId !== value.operationId || value.proofClaim.version !== value.version
      || value.proofClaim.expectedState !== (value.stage === 'mechanism-required' ? 'available' : 'consumed')
      || value.proofClaim.nextState !== 'consumed'
      || (value.stage === 'mechanism-required'
        && (value.proofClaim.claimedProofId !== null || value.proofClaim.consumedAt !== null
          || value.claimedProof !== null))
      || (value.stage !== 'mechanism-required'
        && (typeof value.proofClaim.claimedProofId !== 'string'
          || !/^[A-Za-z0-9_-]{22,96}$/.test(value.proofClaim.claimedProofId)
          || !Number.isSafeInteger(value.proofClaim.consumedAt)
          || !value.claimedProof || typeof value.claimedProof !== 'object'
          || Array.isArray(value.claimedProof)))
      || !(value.executionLeaseId===null||typeof value.executionLeaseId==='string')
      || (typeof value.executionLeaseId==='string'&&!/^[A-Za-z0-9_-]{22}$/.test(value.executionLeaseId))
      || (value.stage==='mechanism-required'?value.executionStage!==null:
        value.stage==='factor-reset-confirmed'?value.executionStage!=='complete':
          !['claimed','pre-revoke','clear','post-revoke','verify'].includes(value.executionStage))) deny();
  return Object.freeze({ ...value, approverUids: Object.freeze(approvers), beforeFactors });
}
function exactProof(value, context) {
  exactKeys(value, ['proofId', 'kind', 'operationId', 'requestFingerprint', 'subjectUid',
    'verifiedAt', 'expiresAt', 'verifierUid']);
  if (typeof value.proofId !== 'string' || !/^[A-Za-z0-9_-]{22,96}$/.test(value.proofId)
      || value.kind !== ACTION_KIND[context.action] || value.operationId !== context.operationId
      || value.requestFingerprint !== context.requestFingerprint || value.subjectUid !== context.subjectUid
      || !Number.isSafeInteger(value.verifiedAt) || !Number.isSafeInteger(value.expiresAt)
      || value.verifiedAt < context.createdAt || value.expiresAt > context.expiresAt
      || value.expiresAt <= value.verifiedAt || value.expiresAt - value.verifiedAt > 300) deny();
  uid(value.verifierUid);
  if (value.kind === 'recovery-code') {
    if (value.verifierUid !== RECOVERY_CODE_PROVIDER) deny();
  } else if (value.verifierUid === RECOVERY_CODE_PROVIDER || value.verifierUid === context.subjectUid
      || context.approverUids.includes(value.verifierUid)) deny();
  if (context.stage !== 'mechanism-required' && context.proofClaim.claimedProofId !== value.proofId) deny();
  return Object.freeze({ ...value });
}
function exactAudit(context, proof) {
  return Object.freeze({ schemaVersion: 'P9_FACTOR_RECOVERY_MECHANISM_V1',
    operationId: context.operationId, requestFingerprint: context.requestFingerprint,
    idempotencyKey: context.idempotencyKey, subjectUid: context.subjectUid,
    action: context.action, approverUids: context.approverUids,
    proofKind: proof.kind, proofId: proof.proofId, verifierUid: proof.verifierUid,
    verifiedAt: proof.verifiedAt, proofExpiresAt: proof.expiresAt });
}

function createPrivilegedFactorRecoveryMechanism({ adapter, proofVerifier, authApi,
  now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!adapter || typeof adapter.prepare !== 'function' || typeof adapter.claimProof !== 'function'
      || typeof adapter.acquireExecutionLease !== 'function'||typeof adapter.validateExecutionLease !== 'function'
      || typeof adapter.advanceExecutionStage !== 'function'
      || typeof adapter.confirmFactorReset !== 'function'
      || !proofVerifier || typeof proofVerifier.verify !== 'function'
      || !authApi || typeof authApi.updateUser !== 'function' || typeof authApi.revokeRefreshTokens !== 'function'
      || typeof authApi.getUser !== 'function' || typeof now !== 'function') deny();
  return Object.freeze({
    execute: async input => {
      try {
        exactKeys(input, ['request', 'proof']);
        const context = exactContext(await adapter.prepare(input.request));
        const expected = Object.freeze({ operationId: context.operationId,
          requestFingerprint: context.requestFingerprint, subjectUid: context.subjectUid,
          kind: ACTION_KIND[context.action] });
        const proof = context.stage === 'mechanism-required'
          ? exactProof(await proofVerifier.verify(input.proof, expected), context)
          : input.proof === null ? exactProof(context.claimedProof, context) : deny();
        const current = now();
        if (!Number.isSafeInteger(current) || current < proof.verifiedAt || current > context.expiresAt
            || (context.stage === 'mechanism-required' && current > proof.expiresAt)
            || (context.stage !== 'mechanism-required'
              && (context.proofClaim.consumedAt < proof.verifiedAt
                || context.proofClaim.consumedAt > proof.expiresAt
                || current < context.proofClaim.consumedAt))) deny();
        if(context.stage==='factor-reset-confirmed')return Object.freeze({status:'ENROLL_NEW_FACTOR_REQUIRED',duplicate:true});
        const audit = exactAudit(context, proof);
        if (await adapter.claimProof(context, context.proofClaim, audit) !== true) deny();
        const leaseId=await adapter.acquireExecutionLease(context);
        if(leaseId===null)return Object.freeze({status:'RECOVERY_QUEUED',duplicate:true});
        const validLease=async()=>{if(await adapter.validateExecutionLease(context,leaseId)!==true)deny();};
        let executionStage=context.executionStage??'claimed',knownInventory=null;await validLease();
        if(executionStage==='claimed'){
          knownInventory=exactUser(await authApi.getUser(context.subjectUid),context.subjectUid);await validLease();
          if(knownInventory.length===0||!sameFactors(knownInventory,context.beforeFactors))deny();
          if(await adapter.advanceExecutionStage(context,leaseId,'claimed','pre-revoke')!==true)deny();executionStage='pre-revoke';}
        if(executionStage==='pre-revoke'){await validLease();await authApi.revokeRefreshTokens(context.subjectUid);await validLease();
          if(await adapter.advanceExecutionStage(context,leaseId,'pre-revoke','clear')!==true)deny();executionStage='clear';}
        if(executionStage==='clear'){await validLease();const inventory=knownInventory??exactUser(await authApi.getUser(context.subjectUid),context.subjectUid);await validLease();
          if(inventory.length!==0&&!sameFactors(inventory,context.beforeFactors))deny();
          if(inventory.length!==0){await authApi.updateUser(context.subjectUid,{multiFactor:null});await validLease();}
          if(await adapter.advanceExecutionStage(context,leaseId,'clear','post-revoke')!==true)deny();executionStage='post-revoke';}
        if(executionStage==='post-revoke'){await validLease();await authApi.revokeRefreshTokens(context.subjectUid);await validLease();
          if(await adapter.advanceExecutionStage(context,leaseId,'post-revoke','verify')!==true)deny();executionStage='verify';}
        if(executionStage!=='verify')deny();await validLease();
        if(exactUser(await authApi.getUser(context.subjectUid),context.subjectUid).length!==0)deny();await validLease();
        if (await adapter.confirmFactorReset(context, audit,leaseId) !== true) deny();
        return Object.freeze({ status: 'ENROLL_NEW_FACTOR_REQUIRED', duplicate: context.stage === 'proof-consumed' });
      } catch { deny(); }
    }
  });
}

module.exports = { RECOVERY_CODE_PROVIDER, createPrivilegedFactorRecoveryMechanism };
