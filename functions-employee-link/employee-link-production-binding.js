'use strict';

const { createHash } = require('node:crypto');
const { createEmployeeLinkTransactionAdapter, operationId } = require('./employee-link-transaction-adapter');
const { createPrivilegedAuthPolicy } = require('./privileged-auth-policy');
const { createDifferentApproverProvider } = require('./different-approver-provider');

function canonicalHash(value) {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
}

function createEmployeeLinkProductionBinding({ admin, timestamp = () => admin.firestore.FieldValue.serverTimestamp() }) {
  if (!admin || typeof admin.firestore !== 'function' || typeof admin.auth !== 'function') {
    throw new Error('Firebase Admin binding is required.');
  }
  const db = admin.firestore();
  const auth = admin.auth();
  const readProfile = async uid => {
    const snapshot = await db.doc(`users/${uid}`).get();
    return snapshot.exists ? snapshot.data() : null;
  };
  const store = {
    read: async documentPath => {
      const snapshot = await db.doc(documentPath).get();
      return snapshot.exists ? snapshot.data() : null;
    },
    transaction: callback => db.runTransaction(transaction => callback({
      get: async documentPath => {
        const snapshot = await transaction.get(db.doc(documentPath));
        return snapshot.exists ? snapshot.data() : null;
      },
      set: (documentPath, value) => transaction.set(db.doc(documentPath), value),
      create: (documentPath, value) => transaction.create(db.doc(documentPath), value),
      countMatches: async (collectionName, field, value, limit) => {
        if (limit !== 2) throw new Error('Employee-link ambiguity query must be capped at two.');
        const snapshot = await transaction.get(db.collection(collectionName).where(field, '==', value).limit(2));
        return snapshot.size;
      }
    }))
  };
  const adapter = createEmployeeLinkTransactionAdapter({ store, authApi: { getUser: uid => auth.getUser(uid) },
    snapshotAuth: user => canonicalHash({ uid: user.uid, email: String(user.email || '').trim().toLowerCase(),
      emailVerified: user.emailVerified === true, disabled: user.disabled === true }),
    snapshotEmployee: employee => canonicalHash({ id: String(employee?.id || ''),
      emailCanonical: String(employee?.emailCanonical || '').trim().toLowerCase(),
      identityVersion: Number(employee?.identityVersion || 0) }), timestamp });
  const privilegedAuth = createPrivilegedAuthPolicy({ readProfile, authApi: { getUser: uid => auth.getUser(uid) } });
  const stateReader = Object.freeze({
    readLink: uid => store.read(`employeeIdentityLinks/${uid}`),
    readOperation: (actorUid, idempotencyKey) => store.read(`employeeIdentityOperations/${operationId(actorUid, idempotencyKey)}`)
  });
  const requireDifferentApprover = createDifferentApproverProvider({ readLink: stateReader.readLink });
  return Object.freeze({ adapter, privilegedAuth, requireDifferentApprover, stateReader });
}

module.exports = { createEmployeeLinkProductionBinding };
