'use strict';

const PROJECT = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const deny = () => { throw new Error('LINKED_FIELD_PROJECT_DENIED'); };
function own(row, key) {
  const descriptor = Object.getOwnPropertyDescriptor(row, key);
  if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return deny();
  return descriptor.value;
}
function uidList(value) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype
      || value.length > 500 || Reflect.ownKeys(value).length !== value.length + 1) return deny();
  const result = Array.from({ length: value.length }, (_, index) => own(value, String(index)));
  if (!result.every(uid => typeof uid === 'string' && UID.test(uid))
      || new Set(result).size !== result.length) return deny();
  return Object.freeze(result);
}

// Unwired strict-domain candidate for a transaction-fresh project document.
// Existing project creation stores status='active'/'inactive'/'complete'. Unlike
// the legacy display fallback, missing/unknown status is NOT treated as active.
// Exact UID arrays remain necessary but not sufficient: callers must still run
// current linked-identity and project policies inside the same transaction.
// No names, emails, roles, creator or assignedProjectIds can grant membership.
function normalizeLinkedFieldProject(row, documentId) {
  try {
    if (typeof documentId !== 'string' || !PROJECT.test(documentId)
        || !row || typeof row !== 'object' || Array.isArray(row)
        || ![Object.prototype, null].includes(Object.getPrototypeOf(row))) return deny();
    if (own(row, 'status') !== 'active') return deny();
    for (const flag of ['archived', 'deleted']) {
      if (Object.hasOwn(row, flag) && own(row, flag) !== false) return deny();
    }
    // Stored IDs, if present, cannot silently contradict the exact read path.
    if (Object.hasOwn(row, 'id') && own(row, 'id') !== documentId) return deny();
    return Object.freeze({ id: documentId, active: true,
      memberUids: uidList(own(row, 'memberUids')), foremanUids: uidList(own(row, 'foremanUids')) });
  } catch { return deny(); }
}

module.exports = { normalizeLinkedFieldProject };
