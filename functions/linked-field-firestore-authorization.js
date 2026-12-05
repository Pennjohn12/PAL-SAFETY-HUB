'use strict';

const { createLinkedFieldFactsReader } = require('./linked-field-facts-reader');
const { createLinkedFieldAuthorization } = require('./linked-field-authorization');
const { normalizeFieldFormPayload } = require('./linked-field-form-payload');
const DOC = /^(?:users|employeeIdentityLinks|employeeIdentityClaims|employees|newHireIntakes)\/[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const PROJECT_DOC = /^projects\/[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const QUERIES = new Set(['employees:emailCanonical', 'newHireIntakes:emailCanonical',
  'employeeIdentityLinks:authUid', 'employeeIdentityLinks:employeeId']);

function requireValue(ok) { if (!ok) throw new Error('LINKED_FIELD_TRANSACTION_DENIED'); }

// Unwired SDK-shaped READ binding. The future writer must pass the current
// Firestore transaction on every retry and commit in that SAME transaction.
// This module never starts a transaction, writes data or supplies a default
// project eligibility/snapshot provider. Returned authorization is not a receipt
// or a capability to write later, outside the transaction used for these reads.
function createLinkedFieldFirestoreAuthorization({ db, authApi, snapshotAuth, snapshotEmployee, normalizeProject } = {}) {
  return Object.freeze({ authorizeInTransaction: async (transaction, body, serverActorUid) => {
    const deny = () => Object.freeze({ allowed: false, code: 'LINKED_FIELD_TRANSACTION_DENIED' });
    try {
      requireValue(db && typeof db.doc === 'function' && typeof db.collection === 'function'
        && transaction && typeof transaction.get === 'function');
      const tx = Object.freeze({ get: async path => {
        requireValue(typeof path === 'string' && (DOC.test(path) || PROJECT_DOC.test(path)));
        const snapshot = await transaction.get(db.doc(path));
        requireValue(snapshot && typeof snapshot.exists === 'boolean');
        if (!snapshot.exists) return null;
        requireValue(typeof snapshot.data === 'function');
        return snapshot.data();
      }, countMatches: async (collection, field, value, cap) => {
        requireValue(QUERIES.has(collection+':'+field) && cap === 2 && typeof value === 'string'
          && value.length > 0 && value.length <= 254);
        const query = db.collection(collection).where(field, '==', value).limit(2);
        const snapshot = await transaction.get(query);
        requireValue(snapshot && Number.isInteger(snapshot.size) && snapshot.size >= 0 && snapshot.size <= 2);
        return snapshot.size;
      } });
      const readTrustedFacts = createLinkedFieldFactsReader({ tx, authApi, snapshotAuth, snapshotEmployee, normalizeProject });
      const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: normalizeFieldFormPayload, readTrustedFacts });
      const result = await authorize(body, serverActorUid);
      return result.allowed === true ? result : deny();
    } catch { return deny(); }
  } });
}

module.exports = { createLinkedFieldFirestoreAuthorization };
