'use strict';

const {
  POLICY_VERSION, authorizePrivilegedFactorChange
} = require('./privileged-factor-recovery-policy');
const { exactReceiptEnvelope } = require('./privileged-factor-receipt');

const SCHEMA_VERSION = 'P9_FACTOR_TRANSACTION_V1';
const RECOVERY = new Set(['lost-factor-recovery', 'emergency-recovery']);

function deny() {
  const error = new Error('Privileged factor transaction denied.');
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
function operationId(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) deny();
  return value;
}
function factor(value) {
  exactKeys(value, ['uid', 'factorId']);
  uid(value.uid);
  if (!['phone', 'totp'].includes(value.factorId)) deny();
  return Object.freeze({ uid: value.uid, factorId: value.factorId });
}
function factors(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 20) deny();
  const result = values.map(factor);
  if (result.some((item, index) => index > 0 && result[index - 1].uid >= item.uid)) deny();
  return Object.freeze(result);
}
function authFactors(user) {
  const values = user?.multiFactor?.enrolledFactors;
  if (!Array.isArray(values)) deny();
  return factors(values.map(item => ({ uid: item?.uid, factorId: item?.factorId }))
    .sort((a, b) => a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0));
}
function sameFactors(left, right) {
  return left.length === right.length && left.every((item, index) =>
    item.uid === right[index].uid && item.factorId === right[index].factorId);
}
function session(value) {
  exactKeys(value, ['uid', 'authTime', 'factorUid', 'factorId']);
  uid(value.uid);
  if (!Number.isSafeInteger(value.authTime) || value.authTime < 1) deny();
  const currentFactor = factor({ uid: value.factorUid, factorId: value.factorId });
  return Object.freeze({ ...value, currentFactor });
}
function exactRequest(input) {
  exactKeys(input, ['request', 'receipts']);
  const value = exactKeys(input.request,
    ['action', 'subjectUid', 'actorSession', 'approvalUids', 'operation']);
  if (!['enroll', 'replace', 'remove', 'lost-factor-recovery', 'emergency-recovery'].includes(value.action)) deny();
  if (!Array.isArray(input.receipts)
      || (RECOVERY.has(value.action) ? input.receipts.length !== 0 : input.receipts.length > 1)) deny();
  uid(value.subjectUid);
  if (!Array.isArray(value.approvalUids)) deny();
  const approvalUids = value.approvalUids.map(uid);
  if (approvalUids.some((item, index) => index > 0 && approvalUids[index - 1] >= item)) deny();
  const recovery = RECOVERY.has(value.action);
  if (approvalUids.length !== (recovery ? 2 : 0)
      || (recovery ? value.actorSession !== null : session(value.actorSession).uid !== value.subjectUid)) deny();
  exactKeys(value.operation, ['operationId', 'idempotencyKey', 'oldFactorUid', 'newFactor']);
  operationId(value.operation.operationId);
  if (input.receipts.length === 1) {
    const allowedStages = value.action === 'replace' ? ['after-add', 'after-remove']
      : value.action === 'enroll' ? ['after-add'] : ['after-remove'];
    exactReceiptEnvelope(input.receipts[0], {
      operationId: value.operation.operationId, subjectUid: value.subjectUid, allowedStages
    });
  }
  return Object.freeze({ ...value, approvalUids,
    actorSession: value.actorSession === null ? null : session(value.actorSession) });
}
function exactLock(value, id, version) {
  exactKeys(value, ['operationId', 'version']);
  if (value.operationId !== id || value.version !== version) deny();
  return value;
}
function profileEvidence(profile, authUser) {
  if (!profile || uid(profile.uid) !== uid(authUser?.uid)
      || !['admin', 'office'].includes(profile.role) || profile.accessLevel !== profile.role
      || !['active', 'factor-recovery-pending', 'factor-recovery-complete'].includes(profile.accountState)
      || typeof profile.disabled !== 'boolean') deny();
  return {
    uid: profile.uid, authUid: authUser.uid, role: profile.role, accessLevel: profile.accessLevel,
    accountState: profile.accountState, profileDisabled: profile.disabled,
    authDisabled: authUser.disabled === true, emailVerified: authUser.emailVerified === true,
    currentEnrollments: authFactors(authUser), operationLock: profile.factorOperationLock ?? null
  };
}
function principalEvidence(profile, authUser, currentSession, now) {
  const subject = profileEvidence(profile, authUser);
  const validAfter = Date.parse(authUser?.tokensValidAfterTime);
  return {
    uid: subject.uid, authUid: subject.authUid, role: subject.role, accessLevel: subject.accessLevel,
    accountState: subject.accountState, profileDisabled: subject.profileDisabled,
    authDisabled: subject.authDisabled, emailVerified: subject.emailVerified,
    authAgeSeconds: now - currentSession.authTime,
    sessionRevoked: !Number.isFinite(validAfter) || currentSession.authTime < Math.floor(validAfter / 1000),
    sessionFactor: currentSession.currentFactor, currentEnrollments: subject.currentEnrollments
  };
}
function expectedInventories(action, before, request) {
  const add = request.newFactor === null ? null
    : factors([...before, factor(request.newFactor)].sort((a, b) => a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0));
  const final = action === 'enroll' ? add
    : action === 'remove' ? factors(before.filter(item => item.uid !== request.oldFactorUid))
      : factors(add.filter(item => item.uid !== request.oldFactorUid));
  return { afterAdd: action === 'remove' ? null : add, final };
}
function initialStage(action) {
  if (RECOVERY.has(action)) return 'mechanism-required';
  return action === 'remove' ? 'awaiting-remove' : 'awaiting-add';
}
function finalStage(action) {
  return action === 'enroll' ? 'after-add-confirmed' : 'after-remove-confirmed';
}
function exactOperation(value, id) {
  exactKeys(value, ['policyVersion', 'operationId', 'requestFingerprint', 'idempotencyKey', 'subjectUid',
    'subjectRole', 'subjectAccessLevel', 'action', 'status', 'version', 'oldFactorUid',
    'newFactor', 'beforeFactors', 'approverUids', 'createdBy', 'createdAt', 'expiresAt', 'attempts',
    'maxAttempts', 'revokeRequired', 'result']);
  if (value.policyVersion !== POLICY_VERSION || operationId(value.operationId) !== id
      || value.requestFingerprint !== id || !/^[A-Za-z0-9_-]{16,96}$/.test(value.idempotencyKey)
      || !['admin', 'office'].includes(value.subjectRole) || value.subjectAccessLevel !== value.subjectRole
      || !['enroll', 'replace', 'remove', 'lost-factor-recovery', 'emergency-recovery'].includes(value.action)
      || !['pending', 'complete'].includes(value.status) || !Number.isSafeInteger(value.version) || value.version < 1
      || !Number.isSafeInteger(value.attempts) || value.attempts < 1 || value.attempts > 5
      || value.maxAttempts !== 5 || value.revokeRequired !== true
      || !Number.isSafeInteger(value.createdAt) || !Number.isSafeInteger(value.expiresAt)
      || value.expiresAt - value.createdAt !== 900 || !Array.isArray(value.approverUids)) deny();
  uid(value.subjectUid);
  uid(value.createdBy);
  const beforeFactors = factors(value.beforeFactors);
  const newFactor = value.newFactor === null ? null : factor(value.newFactor);
  if (value.oldFactorUid !== '') uid(value.oldFactorUid);
  const approverUids = value.approverUids.map(uid);
  if (approverUids.some((item, index) => index > 0 && approverUids[index - 1] >= item)) deny();
  if ((RECOVERY.has(value.action) ? approverUids.length !== 2 : approverUids.length !== 0)) deny();
  if (value.status === 'pending' && value.result !== null) deny();
  if (value.status === 'complete') {
    exactKeys(value.result, ['status', 'finalFactors', 'revoked', 'completedAt', 'attempt']);
    if (value.result.status !== 'complete' || value.result.revoked !== true
        || value.result.attempt !== value.attempts || !Number.isSafeInteger(value.result.completedAt)
        || value.result.completedAt < value.createdAt || value.result.completedAt > value.expiresAt) deny();
    factors(value.result.finalFactors);
  }
  return Object.freeze({ ...value, beforeFactors, newFactor, approverUids });
}
function exactAudit(value, operation) {
  exactKeys(value, ['policyVersion', 'operationId', 'requestFingerprint', 'subjectUid', 'subjectRole',
    'action', 'createdBy', 'approverUids', 'createdAt']);
  if (value.policyVersion !== POLICY_VERSION || value.operationId !== operation.operationId
      || value.requestFingerprint !== operation.requestFingerprint || value.subjectUid !== operation.subjectUid
      || value.subjectRole !== operation.subjectRole || value.action !== operation.action
      || value.createdBy !== operation.createdBy || value.createdAt !== operation.createdAt
      || !Array.isArray(value.approverUids)
      || value.approverUids.join('|') !== operation.approverUids.join('|')) deny();
  return value;
}
function exactCompletion(value, operation, expectedFinal) {
  exactKeys(value, ['schemaVersion', 'operationId', 'requestFingerprint', 'subjectUid', 'action',
    'finalFactors', 'revoked', 'completedAt', 'attempt']);
  const finalFactors = factors(value.finalFactors);
  if (value.schemaVersion !== SCHEMA_VERSION || value.operationId !== operation.operationId
      || value.requestFingerprint !== operation.requestFingerprint || value.subjectUid !== operation.subjectUid
      || value.action !== operation.action || !sameFactors(finalFactors, expectedFinal)
      || value.revoked !== true || value.completedAt !== operation.result?.completedAt
      || value.attempt !== operation.attempts || value.attempt !== operation.result?.attempt) deny();
  return value;
}
function exactWrapper(value, id) {
  exactKeys(value, ['schemaVersion', 'operation', 'stage', 'confirmedFactors', 'claimedAttempts']);
  const operation = exactOperation(value.operation, id);
  if (value.schemaVersion !== SCHEMA_VERSION
      || !Number.isSafeInteger(value.claimedAttempts) || value.claimedAttempts < 0 || value.claimedAttempts > 5) deny();
  const confirmed = factors(value.confirmedFactors);
  const expected = expectedInventories(operation.action, operation.beforeFactors, {
    oldFactorUid: operation.oldFactorUid, newFactor: operation.newFactor
  });
  const validStage = operation.status === 'complete'
    ? value.stage === 'complete' && sameFactors(confirmed, expected.final)
      && sameFactors(factors(operation.result.finalFactors), expected.final)
    : value.stage === initialStage(operation.action) && sameFactors(confirmed, operation.beforeFactors)
      || value.stage === 'after-add-confirmed' && operation.action !== 'remove'
        && sameFactors(confirmed, expected.afterAdd)
      || value.stage === 'after-remove-confirmed' && ['remove', 'replace'].includes(operation.action)
        && sameFactors(confirmed, expected.final);
  if (!validStage || (operation.status === 'complete' && value.claimedAttempts !== operation.attempts)
      || ![operation.attempts, 0].includes(value.claimedAttempts)
      || (value.claimedAttempts === 0 && operation.attempts !== 1)) deny();
  return Object.freeze({ ...value, operation, confirmedFactors: confirmed });
}
function coordinatorContext(wrapper, decision, expected) {
  const operation = wrapper.operation;
  const complete = operation.status === 'complete';
  const transition = wrapper.stage === 'awaiting-add'
    ? 'after-add-confirmed' : wrapper.stage === 'awaiting-remove' || wrapper.stage === 'after-add-confirmed'
      ? 'after-remove-confirmed' : null;
  return Object.freeze({
    kind: RECOVERY.has(operation.action) ? 'recovery' : 'ordinary',
    status: complete ? 'complete' : 'pending', action: operation.action, subjectUid: operation.subjectUid,
    operationId: operation.operationId, requestFingerprint: operation.requestFingerprint,
    attemptClaim: complete ? null : decision.attemptClaim,
    stage: complete ? 'complete' : wrapper.stage,
    stageClaim: complete || RECOVERY.has(operation.action) || !transition ? null : {
      operationId: operation.operationId, version: operation.version,
      expectedStage: wrapper.stage, nextStage: transition
    },
    beforeFactors: operation.beforeFactors, afterAddFactors: expected.afterAdd, finalFactors: expected.final
  });
}

function createPrivilegedFactorTransactionAdapter({ db, authApi, now = () => Math.floor(Date.now() / 1000),
  authorize = authorizePrivilegedFactorChange } = {}) {
  if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function'
      || !authApi || typeof authApi.getUser !== 'function' || typeof now !== 'function'
      || typeof authorize !== 'function') deny();

  const refs = id => ({
    operation: db.collection('privilegedFactorOperations').doc(id),
    audit: db.collection('privilegedFactorPrepareAudit').doc(id),
    completion: db.collection('privilegedFactorCompletionAudit').doc(id)
  });

  async function prepare(input) {
    const request = exactRequest(input);
    const id = request.operation.operationId;
    const named = refs(id);
    const actorUids = request.actorSession ? [request.actorSession.uid] : request.approvalUids;
    const authUids = [...new Set([request.subjectUid, ...actorUids])];
    const authUsers = new Map((await Promise.all(authUids.map(async key => [key, await authApi.getUser(key)]))));
    const profiles = Object.create(null);
    const approvalRecords = Object.create(null);
    const prepared = await db.runTransaction(async transaction => {
      const operationSnap = await transaction.get(named.operation);
      const auditSnap = await transaction.get(named.audit);
      const completionSnap = await transaction.get(named.completion);
      const subjectRef = db.collection('users').doc(request.subjectUid);
      const subjectSnap = await transaction.get(subjectRef);
      if (!subjectSnap.exists) deny();
      profiles[request.subjectUid] = subjectSnap.data();
      for (const actorUid of actorUids) {
        const snap = await transaction.get(db.collection('users').doc(actorUid));
        if (!snap.exists) deny();
        profiles[actorUid] = snap.data();
      }
      for (const approvalUid of request.approvalUids) {
        const snap = await transaction.get(db.collection('privilegedFactorApprovals').doc(`${id}_${approvalUid}`));
        if (!snap.exists) deny();
        approvalRecords[approvalUid] = snap.data();
      }
      const current = now();
      if (!Number.isSafeInteger(current)) deny();
      const subject = profileEvidence(profiles[request.subjectUid], authUsers.get(request.subjectUid));
      const actor = request.actorSession
        ? principalEvidence(profiles[request.actorSession.uid], authUsers.get(request.actorSession.uid),
          request.actorSession, current) : null;
      const approvals = request.approvalUids.map(approvalUid => {
        const record = exactKeys(approvalRecords[approvalUid],
          ['operationId', 'requestFingerprint', 'subjectUid', 'action', 'adminUid',
            'approvedAt', 'authTime', 'factorUid', 'factorId']);
        if (record.operationId !== id || record.requestFingerprint !== id
            || record.subjectUid !== request.subjectUid || record.action !== request.action
            || record.adminUid !== approvalUid) deny();
        return {
          admin: principalEvidence(profiles[approvalUid], authUsers.get(approvalUid),
            session({ uid: approvalUid, authTime: record.authTime,
              factorUid: record.factorUid, factorId: record.factorId }), current),
          operationId: id, requestFingerprint: id, subjectUid: request.subjectUid,
          action: request.action, approvedAt: record.approvedAt
        };
      });
      if (operationSnap.exists) {
        const wrapper = exactWrapper(operationSnap.data(), id);
        if (wrapper.operation.status === 'pending' && completionSnap.exists) deny();
        if (RECOVERY.has(request.action)) {
          exactAudit(auditSnap.exists ? auditSnap.data() : null, wrapper.operation);
          const lock = subject.operationLock;
          if (completionSnap.exists || wrapper.operation.status !== 'pending'
              || wrapper.stage !== 'mechanism-required' || wrapper.claimedAttempts !== 0
              || wrapper.operation.action !== request.action
              || wrapper.operation.subjectUid !== request.subjectUid
              || wrapper.operation.idempotencyKey !== request.operation.idempotencyKey
              || wrapper.operation.oldFactorUid !== request.operation.oldFactorUid
              || JSON.stringify(wrapper.operation.newFactor) !== JSON.stringify(request.operation.newFactor)
              || wrapper.operation.approverUids.join('|') !== request.approvalUids.join('|')
              || subject.accountState !== 'factor-recovery-pending' || !subject.profileDisabled) deny();
          exactLock(lock, id, wrapper.operation.version);
          const decision = authorize({ mode: 'resume', action: request.action, now: current,
            subject, actor, approvals, request: request.operation, operation: wrapper.operation,
            audit: auditSnap.data() });
          if (decision.allowed !== true || decision.duplicate !== false || decision.operation !== null
              || decision.audit !== null || !decision.attemptClaim
              || decision.attemptClaim.operationId !== id
              || decision.attemptClaim.version !== wrapper.operation.version) deny();
          return { wrapper, decision };
        }
        const receiptStage = input.receipts.length === 1 ? input.receipts[0]?.stage : null;
        const replayStage = wrapper.stage === 'after-add-confirmed' && receiptStage === 'after-add'
          ? 'awaiting-add'
          : wrapper.stage === 'after-remove-confirmed' && receiptStage === 'after-remove'
            ? request.action === 'replace' ? 'after-add-confirmed' : 'awaiting-remove'
            : null;
        if (replayStage) {
          const policyOperation = wrapper.operation.attempts === 5
            ? { ...wrapper.operation, attempts: 4 } : wrapper.operation;
          const replayDecision = authorize({ mode: 'resume', action: request.action, now: current,
            subject, actor, approvals, request: request.operation, operation: policyOperation,
            audit: auditSnap.exists ? auditSnap.data() : null });
          if (replayDecision.allowed !== true || replayDecision.duplicate !== false) deny();
          return {
            wrapper: { ...wrapper, stage: replayStage },
            decision: { ...replayDecision, attemptClaim: {
              operationId: id, version: wrapper.operation.version,
              expectedAttempts: wrapper.claimedAttempts - 1, nextAttempt: wrapper.claimedAttempts
            }}
          };
        }
        const decision = authorize({ mode: 'resume', action: request.action, now: current,
          subject, actor, approvals, request: request.operation, operation: wrapper.operation,
          audit: auditSnap.exists ? auditSnap.data() : null });
        if (decision.duplicate) {
          const expected = expectedInventories(request.action, wrapper.operation.beforeFactors, request.operation);
          exactCompletion(completionSnap.exists ? completionSnap.data() : null, wrapper.operation, expected.final);
        }
        const resumedDecision = !decision.duplicate && wrapper.claimedAttempts === 0
            && wrapper.operation.attempts === 1
          ? { ...decision, attemptClaim: {
            operationId: id, version: wrapper.operation.version, expectedAttempts: 0, nextAttempt: 1
          }} : decision;
        return { wrapper, decision: resumedDecision };
      }
      if (auditSnap.exists || completionSnap.exists || subject.operationLock !== null) deny();
      const decision = authorize({ mode: 'new', action: request.action, now: current,
        subject, actor, approvals, request: request.operation, operation: null, audit: null });
      const wrapper = {
        schemaVersion: SCHEMA_VERSION, operation: decision.operation,
        stage: initialStage(request.action), confirmedFactors: decision.operation.beforeFactors,
        claimedAttempts: 0
      };
      transaction.create(named.operation, wrapper);
      transaction.create(named.audit, decision.audit);
      const profileUpdate = { factorOperationLock: {
        operationId: id, version: decision.operation.version
      }};
      if (RECOVERY.has(request.action)) {
        profileUpdate.accountState = 'factor-recovery-pending';
        profileUpdate.disabled = true;
      }
      transaction.update(subjectRef, profileUpdate);
      return { wrapper, decision };
    });
    const expected = expectedInventories(request.action, prepared.wrapper.operation.beforeFactors, request.operation);
    return coordinatorContext(prepared.wrapper, prepared.decision, expected);
  }

  async function claimAttempt(context, claim) {
    const named = refs(context.operationId);
    return db.runTransaction(async transaction => {
      const [snap, auditSnap, profileSnap] = await Promise.all([
        transaction.get(named.operation), transaction.get(named.audit),
        transaction.get(db.collection('users').doc(context.subjectUid))
      ]);
      if (!snap.exists || !auditSnap.exists || !profileSnap.exists) return false;
      const wrapper = exactWrapper(snap.data(), context.operationId);
      const operation = wrapper.operation;
      exactAudit(auditSnap.data(), operation);
      const profile = profileSnap.data();
      const lock = profile.factorOperationLock;
      try { exactLock(lock, context.operationId, operation.version); } catch { return false; }
      const confirmedReplay = context.stageClaim && wrapper.stage === context.stageClaim.nextStage
        && wrapper.claimedAttempts === claim.nextAttempt && operation.attempts === claim.nextAttempt;
      if (confirmedReplay && operation.requestFingerprint === context.requestFingerprint
          && operation.version === claim.version
          && profile.uid === context.subjectUid && profile.role === operation.subjectRole
          && profile.accessLevel === operation.subjectAccessLevel && profile.accountState === 'active'
          && profile.disabled === false) return true;
      if (operation.requestFingerprint !== context.requestFingerprint || operation.version !== claim.version
          || wrapper.stage !== context.stage || wrapper.claimedAttempts !== claim.expectedAttempts
          || claim.nextAttempt !== claim.expectedAttempts + 1
          || (claim.nextAttempt === 1 ? operation.attempts !== 1 : operation.attempts !== claim.expectedAttempts)
          || profile.uid !== context.subjectUid || profile.role !== operation.subjectRole
          || profile.accessLevel !== operation.subjectAccessLevel
          || profile.accountState !== 'active' || profile.disabled !== false) return false;
      transaction.update(named.operation, {
        claimedAttempts: claim.nextAttempt,
        operation: claim.nextAttempt === 1 ? operation : { ...operation, attempts: claim.nextAttempt }
      });
      return true;
    });
  }

  async function confirmStage(context, claim, receiptStage, inventory) {
    const named = refs(context.operationId);
    return db.runTransaction(async transaction => {
      const [operationSnap, auditSnap, profileSnap] = await Promise.all([
        transaction.get(named.operation), transaction.get(named.audit),
        transaction.get(db.collection('users').doc(context.subjectUid))
      ]);
      if (!operationSnap.exists || !auditSnap.exists || !profileSnap.exists) return false;
      const wrapper = exactWrapper(operationSnap.data(), context.operationId);
      exactAudit(auditSnap.data(), wrapper.operation);
      const profile = profileSnap.data();
      const lock = profile?.factorOperationLock;
      try { exactLock(lock, context.operationId, wrapper.operation.version); } catch { return false; }
      const canonicalInventory = factors(inventory);
      const expectedInventory = receiptStage === 'after-add'
        ? context.afterAddFactors : context.finalFactors;
      const confirmedReplay = wrapper.stage === claim.nextStage
        && wrapper.claimedAttempts === context.attemptClaim.nextAttempt
        && wrapper.operation.attempts === context.attemptClaim.nextAttempt
        && sameFactors(wrapper.confirmedFactors, canonicalInventory);
      if (confirmedReplay && sameFactors(canonicalInventory, expectedInventory)
          && profile.uid === context.subjectUid && profile.role === wrapper.operation.subjectRole
          && profile.accessLevel === wrapper.operation.subjectAccessLevel && profile.accountState === 'active'
          && profile.disabled === false) return true;
      if (wrapper.operation.requestFingerprint !== context.requestFingerprint
          || wrapper.operation.status !== 'pending' || wrapper.operation.version !== claim.version
          || wrapper.operation.attempts !== context.attemptClaim.nextAttempt
          || wrapper.claimedAttempts !== context.attemptClaim.nextAttempt
          || wrapper.stage !== claim.expectedStage || claim.nextStage !== context.stageClaim.nextStage
          || profile.uid !== context.subjectUid || profile.role !== wrapper.operation.subjectRole
          || profile.accessLevel !== wrapper.operation.subjectAccessLevel
          || profile.accountState !== 'active' || profile.disabled !== false
          || !sameFactors(canonicalInventory, expectedInventory)) return false;
      transaction.update(named.operation, { stage: claim.nextStage, confirmedFactors: canonicalInventory });
      return true;
    });
  }

  async function complete(context, finalInventory) {
    const named = refs(context.operationId);
    return db.runTransaction(async transaction => {
      const [operationSnap, auditSnap, completionSnap, profileSnap] = await Promise.all([
        transaction.get(named.operation), transaction.get(named.audit), transaction.get(named.completion),
        transaction.get(db.collection('users').doc(context.subjectUid))
      ]);
      if (!operationSnap.exists || !auditSnap.exists || completionSnap.exists || !profileSnap.exists) return false;
      const wrapper = exactWrapper(operationSnap.data(), context.operationId);
      exactAudit(auditSnap.data(), wrapper.operation);
      const profile = profileSnap.data();
      const lock = profile.factorOperationLock;
      const current = now();
      try { exactLock(lock, context.operationId, wrapper.operation.version); } catch { return false; }
      if (wrapper.operation.status !== 'pending' || wrapper.stage !== finalStage(context.action)
          || wrapper.operation.requestFingerprint !== context.requestFingerprint
          || wrapper.operation.attempts !== context.attemptClaim.nextAttempt
          || wrapper.claimedAttempts !== context.attemptClaim.nextAttempt
          || profile.uid !== context.subjectUid || profile.role !== wrapper.operation.subjectRole
          || profile.accessLevel !== wrapper.operation.subjectAccessLevel || profile.accountState !== 'active'
          || profile.disabled !== false || !sameFactors(factors(finalInventory), context.finalFactors)
          || !Number.isSafeInteger(current) || current > wrapper.operation.expiresAt) return false;
      const result = { status: 'complete', finalFactors: context.finalFactors, revoked: true,
        completedAt: current, attempt: wrapper.operation.attempts };
      transaction.update(named.operation, {
        operation: { ...wrapper.operation, status: 'complete', result },
        stage: 'complete', confirmedFactors: context.finalFactors
      });
      transaction.update(db.collection('users').doc(context.subjectUid), { factorOperationLock: null });
      transaction.create(named.completion, {
        schemaVersion: SCHEMA_VERSION, operationId: context.operationId,
        requestFingerprint: context.requestFingerprint, subjectUid: context.subjectUid,
        action: context.action, finalFactors: context.finalFactors,
        revoked: true, completedAt: current, attempt: wrapper.operation.attempts
      });
      return true;
    });
  }

  return Object.freeze({ prepare, claimAttempt, confirmStage, complete });
}

module.exports = { SCHEMA_VERSION, createPrivilegedFactorTransactionAdapter };
