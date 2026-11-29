'use strict';

const { createLinkedFieldFirestoreAuthorization } = require('./linked-field-firestore-authorization');
const { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee } = require('./linked-field-snapshot-providers');

// Unwired and READ-only: reuse the actual transaction composition with reviewed
// canonical snapshots. Project eligibility remains a mandatory trusted provider;
// no default SDK, project-status interpretation, writer, transaction start or
// client-controlled provider/snapshot override is supplied here.
function createLinkedFieldProductionReadBinding(options) {
  const fail = () => { throw new Error('LINKED_FIELD_READ_PROVIDER_DENIED'); };
  try {
    if (!options || typeof options !== 'object' || Array.isArray(options)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(options))) return fail();
    const keys = ['db', 'authApi', 'normalizeProject'];
    if (Reflect.ownKeys(options).length !== keys.length) return fail();
    const values = Object.fromEntries(keys.map(key => {
      const descriptor = Object.getOwnPropertyDescriptor(options, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return fail();
      return [key, descriptor.value];
    }));
    if (!values.db || typeof values.db.doc !== 'function' || typeof values.db.collection !== 'function'
      || !values.authApi || typeof values.authApi.getUser !== 'function'
      || typeof values.normalizeProject !== 'function') return fail();
    return createLinkedFieldFirestoreAuthorization({ ...values,
      snapshotAuth: snapshotLinkedFieldAuth, snapshotEmployee: snapshotLinkedFieldEmployee });
  } catch { return fail(); }
}

module.exports = { createLinkedFieldProductionReadBinding };
