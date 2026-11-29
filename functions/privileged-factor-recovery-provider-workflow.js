'use strict';

const crypto = require('node:crypto');
const {
  validatePrivilegedFactorRecoveryOperation
} = require('./privileged-factor-recovery-proof-issuer');
const {createPrivilegedFactorRecoverySecurityEvent}=
  require('./privileged-factor-recovery-security-event');

const CODE_SET_SCHEMA = 'P9_RECOVERY_CODE_SET_V1';
const CODE_CLAIM_SCHEMA = 'P9_RECOVERY_CODE_CLAIM_V1';
const OFFLINE_CLAIM_SCHEMA = 'P9_OFFLINE_IDENTITY_CLAIM_V1';
const RECOVERY_CODE_PROVIDER = 'pal-recovery-code-v1';
const CODE_COUNT = 10;

function deny() {
  const error = new Error('Privileged factor recovery provider denied.');
  error.code = 'permission-denied';
  throw error;
}
function exact(value, names) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join('|') !== [...names].sort().join('|')) deny();
  return value;
}
function uid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny();
  return value;
}
function oid(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function keyId(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(value)) deny();
  return value;
}
function integer(value) {
  if (!Number.isSafeInteger(value) || value < 1) deny();
  return value;
}
function pepper(value) {
  exact(value, ['keyId', 'key']);
  keyId(value.keyId);
  if (!(value.key instanceof Uint8Array) || value.key.byteLength < 32 || value.key.byteLength > 64) deny();
  return Object.freeze({ keyId: value.keyId, key: Buffer.from(value.key) });
}
function parseCode(value) {
  if (typeof value !== 'string') deny();
  const match = /^P9R1-([A-Za-z0-9_-]{16})-([A-Za-z0-9_-]{43})$/.exec(value);
  if (!match) deny();
  return Object.freeze({ codeId: match[1], secret: match[2] });
}
function verifier(key, subjectUid, generation, codeId, secret) {
  const message = JSON.stringify([CODE_SET_SCHEMA, subjectUid, generation, codeId, secret]);
  return crypto.createHmac('sha256', key).update(message, 'utf8').digest('base64url');
}
function equalVerifier(left, right) {
  if (typeof left !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(left)
      || typeof right !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(right)) deny();
  return crypto.timingSafeEqual(Buffer.from(left, 'ascii'), Buffer.from(right, 'ascii'));
}
function codeEntry(value) {
  exact(value, ['codeId', 'verifier', 'state', 'consumedAt', 'consumedByOperationId']);
  if (typeof value.codeId !== 'string' || !/^[A-Za-z0-9_-]{16}$/.test(value.codeId)
      || typeof value.verifier !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value.verifier)
      || !['available', 'consumed'].includes(value.state)) deny();
  if (value.state === 'available') {
    if (value.consumedAt !== null || value.consumedByOperationId !== null) deny();
  } else {
    integer(value.consumedAt); oid(value.consumedByOperationId);
  }
  return value;
}
function codeSet(value, subjectUid) {
  exact(value, ['schemaVersion', 'subjectUid', 'generation', 'pepperKeyId', 'createdAt', 'codes']);
  if (value.schemaVersion !== CODE_SET_SCHEMA || value.subjectUid !== subjectUid) deny();
  integer(value.generation); integer(value.createdAt); keyId(value.pepperKeyId);
  if (!Array.isArray(value.codes) || value.codes.length !== CODE_COUNT) deny();
  value.codes.forEach(codeEntry);
  if (value.codes.some((entry, index) => index > 0 && value.codes[index - 1].codeId >= entry.codeId)) deny();
  return value;
}
function outcome(operation, verifierUid) {
  return Object.freeze({
    operationId: operation.operationId,
    requestFingerprint: operation.operationId,
    subjectUid: operation.subjectUid,
    action: operation.action,
    kind: operation.action === 'lost-factor-recovery' ? 'recovery-code' : 'offline-identity',
    verifierUid
  });
}
function claim(value, operation, set, entry) {
  exact(value, ['schemaVersion', 'operationId', 'requestFingerprint', 'subjectUid', 'action', 'kind',
    'verifierUid', 'generation', 'codeId', 'consumedAt']);
  if (value.schemaVersion !== CODE_CLAIM_SCHEMA || value.operationId !== operation.operationId
      || value.requestFingerprint !== operation.operationId || value.subjectUid !== operation.subjectUid
      || value.action !== 'lost-factor-recovery' || value.kind !== 'recovery-code'
      || value.verifierUid !== RECOVERY_CODE_PROVIDER || value.generation !== set.generation
      || value.codeId !== entry.codeId || value.consumedAt !== entry.consumedAt) deny();
  integer(value.consumedAt);
  return value;
}
function offlineClaim(value,operation){
  exact(value,['schemaVersion','operationId','requestFingerprint','subjectUid','action','kind','verifierUid',
    'verifiedAt','expiresAt']);
  if(value.schemaVersion!==OFFLINE_CLAIM_SCHEMA||value.operationId!==operation.operationId
      ||value.requestFingerprint!==operation.operationId||value.subjectUid!==operation.subjectUid
      ||value.action!=='emergency-recovery'||value.kind!=='offline-identity')deny();
  uid(value.verifierUid);integer(value.verifiedAt);integer(value.expiresAt);
  if(value.verifiedAt<operation.createdAt||value.expiresAt>operation.expiresAt
      ||value.expiresAt<=value.verifiedAt||value.expiresAt-value.verifiedAt>300)deny();return value;
}

function createPrivilegedFactorRecoveryProviderWorkflow({
  db,
  pepperStore,
  offlineVerifier,
  randomBytes,
  now = () => Math.floor(Date.now() / 1000)
} = {}) {
  if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function'
      || !pepperStore || typeof pepperStore.getActive !== 'function'
      || typeof pepperStore.getById !== 'function'
      || !offlineVerifier || typeof offlineVerifier.verifyOperation !== 'function'
      || typeof randomBytes !== 'function' || typeof now !== 'function') deny();

  return Object.freeze({
    rotateRecoveryCodes: async input => {
      try {
        exact(input, ['subjectUid']);
        const subjectUid = uid(input.subjectUid);
        const active = pepper(await pepperStore.getActive());
        const current = integer(now());
        const ref = db.collection('privilegedFactorRecoveryCodeSets').doc(subjectUid);
        return await db.runTransaction(async tx => {
          const snapshot = await tx.get(ref);
          const previous = snapshot.exists ? codeSet(snapshot.data(), subjectUid) : null;
          const generation = previous === null ? 1 : integer(previous.generation + 1);
          const generated = [];
          const seen = new Set();
          for (let index = 0; index < CODE_COUNT; index += 1) {
            const idBytes = randomBytes(12);
            const secretBytes = randomBytes(32);
            if (!(idBytes instanceof Uint8Array) || idBytes.byteLength !== 12
                || !(secretBytes instanceof Uint8Array) || secretBytes.byteLength !== 32) deny();
            const codeId = Buffer.from(idBytes).toString('base64url');
            const secret = Buffer.from(secretBytes).toString('base64url');
            if (seen.has(codeId)) deny();
            seen.add(codeId);
            generated.push({
              raw: `P9R1-${codeId}-${secret}`,
              stored: { codeId, verifier: verifier(active.key, subjectUid, generation, codeId, secret),
                state: 'available', consumedAt: null, consumedByOperationId: null }
            });
          }
          generated.sort((left, right) => left.stored.codeId < right.stored.codeId ? -1 : 1);
          const event=createPrivilegedFactorRecoverySecurityEvent({eventType:'ROTATION_COMPLETED',subjectUid,
            generation,createdAt:current}),eventRef=db.collection('privilegedFactorRecoverySecurityEvents').doc(event.eventId),
            eventSnap=await tx.get(eventRef);if(eventSnap.exists)deny();
          tx.set(ref, { schemaVersion: CODE_SET_SCHEMA, subjectUid, generation,
            pepperKeyId: active.keyId, createdAt: current, codes: generated.map(item => item.stored) });
          tx.create(eventRef,event);
          return Object.freeze({ generation, recoveryCodes: Object.freeze(generated.map(item => item.raw)) });
        });
      } catch { deny(); }
    },

    verifyRecoveryCode: async input => {
      try {
        exact(input, ['operationId', 'requestFingerprint', 'subjectUid', 'action', 'recoveryCode']);
        const operationId = oid(input.operationId);
        if (input.requestFingerprint !== operationId || input.action !== 'lost-factor-recovery') deny();
        const subjectUid = uid(input.subjectUid);
        const supplied = parseCode(input.recoveryCode);
        const setRef = db.collection('privilegedFactorRecoveryCodeSets').doc(subjectUid);
        const preliminary = await setRef.get();
        if (!preliminary.exists) deny();
        const initialSet = codeSet(preliminary.data(), subjectUid);
        const selectedPepper = pepper(await pepperStore.getById(initialSet.pepperKeyId));
        if (selectedPepper.keyId !== initialSet.pepperKeyId) deny();
        const current = integer(now());
        const operationRef = db.collection('privilegedFactorOperations').doc(operationId);
        const claimRef = db.collection('privilegedFactorRecoveryProviderClaims').doc(operationId);
        return await db.runTransaction(async tx => {
          const [operationSnapshot, setSnapshot, claimSnapshot] = await Promise.all([
            tx.get(operationRef), tx.get(setRef), tx.get(claimRef)
          ]);
          if (!operationSnapshot.exists || !setSnapshot.exists) deny();
          const operation = validatePrivilegedFactorRecoveryOperation(operationSnapshot.data(), operationId);
          const set = codeSet(setSnapshot.data(), subjectUid);
          if (operation.subjectUid !== subjectUid || operation.action !== 'lost-factor-recovery'
              || current < operation.createdAt || current > operation.expiresAt
              || set.generation !== initialSet.generation || set.pepperKeyId !== selectedPepper.keyId) deny();
          const entry = set.codes.find(item => item.codeId === supplied.codeId);
          if (!entry || !equalVerifier(entry.verifier, verifier(selectedPepper.key, subjectUid,
            set.generation, supplied.codeId, supplied.secret))) deny();
          if (claimSnapshot.exists) {
            claim(claimSnapshot.data(), operation, set, entry);
            if (entry.state !== 'consumed' || entry.consumedByOperationId !== operationId) deny();
            return outcome(operation, RECOVERY_CODE_PROVIDER);
          }
          if (entry.state !== 'available') deny();
          const codes = set.codes.map(item => item.codeId === entry.codeId
            ? { ...item, state: 'consumed', consumedAt: current, consumedByOperationId: operationId }
            : item);
          tx.update(setRef, { codes });
          tx.create(claimRef, { schemaVersion: CODE_CLAIM_SCHEMA, operationId,
            requestFingerprint: operationId, subjectUid, action: operation.action, kind: 'recovery-code',
            verifierUid: RECOVERY_CODE_PROVIDER, generation: set.generation, codeId: entry.codeId,
            consumedAt: current });
          return outcome(operation, RECOVERY_CODE_PROVIDER);
        });
      } catch { deny(); }
    },

    verifyOfflineIdentity: async input => {
      try {
        exact(input, ['operationId', 'requestFingerprint', 'subjectUid', 'action', 'authorizedVerifierUid']);
        const operationId = oid(input.operationId);
        if (input.requestFingerprint !== operationId || input.action !== 'emergency-recovery') deny();
        const subjectUid = uid(input.subjectUid),authorizedVerifierUid=uid(input.authorizedVerifierUid);
        const operationRef=db.collection('privilegedFactorOperations').doc(operationId);
        const claimRef=db.collection('privilegedFactorRecoveryProviderClaims').doc(operationId);
        const [snapshot,existingClaim]=await Promise.all([operationRef.get(),claimRef.get()]);
        if (!snapshot.exists) deny();
        const operation = validatePrivilegedFactorRecoveryOperation(snapshot.data(), operationId),preflightTime=integer(now());
        if (operation.subjectUid !== subjectUid || operation.action !== 'emergency-recovery'
            ||preflightTime<operation.createdAt||preflightTime>operation.expiresAt) deny();
        if(existingClaim.exists){const stored=offlineClaim(existingClaim.data(),operation);
          if(preflightTime>stored.expiresAt||stored.verifierUid!==authorizedVerifierUid)deny();return outcome(operation,stored.verifierUid);}
        const verified = await offlineVerifier.verifyOperation(Object.freeze({ operationId, subjectUid }));
        exact(verified, ['operationId', 'subjectUid', 'verifierUid']);
        if (verified.operationId !== operationId || verified.subjectUid !== subjectUid) deny();
        const verifierUid = uid(verified.verifierUid);
        if (verifierUid!==authorizedVerifierUid||verifierUid === RECOVERY_CODE_PROVIDER || verifierUid === subjectUid
            || operation.approverUids.includes(verifierUid)) deny();
        return await db.runTransaction(async tx=>{const [opSnap,claimSnap]=await Promise.all([
          tx.get(operationRef),tx.get(claimRef)]);if(!opSnap.exists)deny();
          const currentOperation=validatePrivilegedFactorRecoveryOperation(opSnap.data(),operationId);
          const current=integer(now());if(currentOperation.subjectUid!==subjectUid
              ||currentOperation.action!=='emergency-recovery'||current<currentOperation.createdAt
              ||current>currentOperation.expiresAt)deny();
          if(claimSnap.exists){const stored=offlineClaim(claimSnap.data(),currentOperation);
            if(current>stored.expiresAt||stored.verifierUid!==authorizedVerifierUid)deny();return outcome(currentOperation,stored.verifierUid);}
          const expiresAt=Math.min(currentOperation.expiresAt,current+300);if(expiresAt<=current)deny();
          tx.create(claimRef,{schemaVersion:OFFLINE_CLAIM_SCHEMA,operationId,requestFingerprint:operationId,
            subjectUid,action:'emergency-recovery',kind:'offline-identity',verifierUid,verifiedAt:current,expiresAt});
          return outcome(currentOperation,verifierUid);});
      } catch { deny(); }
    }
  });
}

module.exports = {
  CODE_SET_SCHEMA,
  CODE_CLAIM_SCHEMA,
  OFFLINE_CLAIM_SCHEMA,
  createPrivilegedFactorRecoveryProviderWorkflow
};
