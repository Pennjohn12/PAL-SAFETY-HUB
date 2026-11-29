const admin = require('firebase-admin');
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { defineString } = require('firebase-functions/params');
const accountAdmin = require('./account-admin-workflow');
const { createAccountAdminTransactionAdapter } = require('./account-admin-transaction-adapter');
const { createPrivilegedAuthPolicy } = require('./privileged-auth-policy');
const observability = require('./account-admin-observability');

admin.initializeApp();
const db = admin.firestore();
const ACCOUNT_ADMIN_SERVICE_ACCOUNT = defineString('PAL_ACCOUNT_ADMIN_SERVICE_ACCOUNT');
const BOOTSTRAP_ADMIN_EMAILS = new Set([
  'jvpanettiere@gmail.com',
  'jvpanettiere@outlook.com',
  'adilorenzo@palcorp.com',
  'jpanettiere@palcorp.com',
  'john.panettiere@palcorp.com',
  'pennj@palcorp.com'
]);

function cleanEmail(value) {
  return String(value || '').trim().toLowerCase();
}

const accountAdminTransactions = createAccountAdminTransactionAdapter({
  db,
  authApi: admin.auth(),
  fieldValue: admin.firestore.FieldValue,
  bootstrapEmails: BOOTSTRAP_ADMIN_EMAILS,
  cleanEmail
});

async function getUserProfile(uid) {
  if (!uid) return {};
  const snap = await db.collection('users').doc(uid).get();
  return snap.exists ? snap.data() || {} : {};
}

const privilegedAuth = createPrivilegedAuthPolicy({ readProfile: getUserProfile,
  authApi: { getUser: uid => admin.auth().getUser(uid) } });

async function assertLiveAccountAdmin(request) {
  const adminEvidence = await privilegedAuth.requireAdminAuthority(request);
  const freshEvidence = await privilegedAuth.requireFreshMfa(request);
  if (adminEvidence !== freshEvidence) throw new Error('Privileged evidence mismatch.');
  return { actor: { uid: freshEvidence.uid, email: freshEvidence.email },
    tokenEmail: freshEvidence.email, privilegedEvidence: freshEvidence };
}

function accountAdminError(error, context) {
  if (error instanceof HttpsError) return error;
  const message = String(error?.message || 'Account administration failed.');
  if (observability.isExpectedPreconditionMessage(message)) {
    return new HttpsError('failed-precondition', message.slice(0, 300));
  }
  const safe = observability.safeDetails(error, context);
  console.error('Account administration operation failed', safe);
  return new HttpsError('unavailable',
    'The account change did not finish. It remains fail-closed and can be retried with the same request.', safe);
}

async function executeAccountAdminAction(request, action) {
  const context = observability.createContext(action);
  try {
    const { actor, tokenEmail, privilegedEvidence } = await assertLiveAccountAdmin(request);
    if (tokenEmail !== cleanEmail(request.auth?.token?.email)) throw new Error('Actor identity mismatch.');
    const coordinate = accountAdmin.createAccountAdminCoordinator({
      prepare: (auth, rawData, expectedAction) => { observability.setStage(context, 'prepare');
        return accountAdminTransactions.begin(auth, rawData, expectedAction, actor, privilegedEvidence,
          substage => observability.setPrepareSubstage(context, substage)); },
      updateAuth: (uid, update) => { observability.setStage(context, 'auth-update'); return admin.auth().updateUser(uid, update); },
      revokeTokens: uid => { observability.setStage(context, 'token-revoke'); return admin.auth().revokeRefreshTokens(uid); },
      finish: (operation, newState) => { observability.setStage(context, 'finish'); return accountAdminTransactions.finish(operation, newState); }
    });
    return await coordinate({ auth: request.auth, data: request.data || {}, action });
  } catch (error) {
    throw accountAdminError(error, context);
  }
}

exports.assignUserRoleV1 = onCall({ region: 'us-central1', cors: true, timeoutSeconds: 60,
  memory: '256MiB', serviceAccount: ACCOUNT_ADMIN_SERVICE_ACCOUNT }, request =>
  executeAccountAdminAction(request, 'assign-role'));
exports.disableUserAccountV1 = onCall({ region: 'us-central1', cors: true, timeoutSeconds: 60,
  memory: '256MiB', serviceAccount: ACCOUNT_ADMIN_SERVICE_ACCOUNT }, request =>
  executeAccountAdminAction(request, 'disable'));
exports.reenableUserAccountV1 = onCall({ region: 'us-central1', cors: true, timeoutSeconds: 60,
  memory: '256MiB', serviceAccount: ACCOUNT_ADMIN_SERVICE_ACCOUNT }, request =>
  executeAccountAdminAction(request, 'reenable'));

exports.getMyPendingAccountOperationV1 = onCall({ region: 'us-central1', cors: true, timeoutSeconds: 30,
  memory: '256MiB', serviceAccount: ACCOUNT_ADMIN_SERVICE_ACCOUNT }, async request => {
  const context = observability.createContext('recovery');
  try {
    const { actor } = await assertLiveAccountAdmin(request);
    observability.setStage(context, 'recovery');
    const targetUid = String(request.data?.targetUid || '').trim();
    if (!/^[A-Za-z0-9:_-]{1,160}$/.test(targetUid) || targetUid === actor.uid) {
      throw new Error('A different target account is required.');
    }
    const targetAuth = await admin.auth().getUser(targetUid);
    const targetRef = db.collection('users').doc(targetUid);
    return await db.runTransaction(async transaction => {
      const targetSnap = await transaction.get(targetRef);
      if (!targetSnap.exists) throw new Error('Target account profile was not found.');
      const target = targetSnap.data() || {};
      const lock = target.accountAdminLock || {};
      if (!/^[a-f0-9]{64}$/.test(String(lock.operationId || '')) || !Number.isFinite(Number(lock.version))) {
        throw new Error('No recoverable pending account operation exists.');
      }
      const operationRef = db.collection('accountAdminOperations').doc(lock.operationId);
      const recoveryAuditRef = db.collection('accountAdminRecoveryAudit').doc(lock.operationId);
      const [operationSnap, recoveryAuditSnap] = await Promise.all([
        transaction.get(operationRef), transaction.get(recoveryAuditRef)
      ]);
      if (!operationSnap.exists) throw new Error('Pending account operation record is missing.');
      const operation = operationSnap.data() || {};
      if (operation.status !== 'pending' || operation.actorUid !== actor.uid || operation.targetUid !== targetUid
        || Number(operation.operationVersion) !== Number(lock.version)) {
        throw new Error('Pending account operation ownership mismatch.');
      }
      const recoveredRequest = accountAdmin.normalizeRequest({ action: operation.action, targetUid,
        nextRole: operation.newRole, reason: operation.reason, idempotencyKey: operation.idempotencyKey });
      const fingerprint = accountAdmin.requestFingerprint(actor.uid, recoveredRequest);
      accountAdmin.requirePendingOperation({ operation, requestFingerprint: fingerprint, profile: target,
        authUser: targetAuth, targetUid, operationId: lock.operationId });
      if (!recoveryAuditSnap.exists) {
        transaction.create(recoveryAuditRef, { actorUid: actor.uid, targetUid, operationId: lock.operationId,
          action: operation.action, operationVersion: Number(lock.version), occurredAt: admin.firestore.FieldValue.serverTimestamp() });
      }
      return { targetUid, action: recoveredRequest.action, nextRole: recoveredRequest.nextRole,
        reason: recoveredRequest.reason, idempotencyKey: recoveredRequest.idempotencyKey };
    });
  } catch (error) {
    throw accountAdminError(error, context);
  }
});
