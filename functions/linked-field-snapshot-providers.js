'use strict';

const { createHash } = require('node:crypto');
const { canonicalEmail } = require('./employee-link-policy');
const ID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;

function denied() { throw new Error('LINKED_FIELD_SNAPSHOT_DENIED'); }
function data(value, key, optional = false) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return denied();
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  if (!descriptor && optional && !(key in value)) return undefined;
  if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return denied();
  return descriptor.value;
}
function identifier(value) {
  if (typeof value !== 'string' || !ID.test(value)) return denied();
  return value;
}
function hash(value) { return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex'); }

// Unwired canonical READ providers. Hash order/fields match the reviewed link
// production binding for this strict input domain; extra SDK fields are not
// identity evidence. Missing identityVersion uses that binding's existing zero.
// Other malformed/legacy coercions deny, never silently migrate stored hashes.
function snapshotLinkedFieldAuth(auth) {
  try {
    const uid = identifier(data(auth, 'uid'));
    const email = canonicalEmail(data(auth, 'email'));
    const emailVerified = data(auth, 'emailVerified'), disabled = data(auth, 'disabled');
    if (typeof emailVerified !== 'boolean' || typeof disabled !== 'boolean') return denied();
    return hash({ uid, email, emailVerified, disabled });
  } catch { return denied(); }
}

function snapshotLinkedFieldEmployee(employee) {
  try {
    const id = identifier(data(employee, 'id'));
    const emailCanonical = canonicalEmail(data(employee, 'emailCanonical'));
    const raw = data(employee, 'identityVersion', true);
    const identityVersion = raw === undefined ? 0 : raw;
    if (!Number.isSafeInteger(identityVersion) || identityVersion < 0) return denied();
    return hash({ id, emailCanonical, identityVersion });
  } catch { return denied(); }
}

module.exports = { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee };
