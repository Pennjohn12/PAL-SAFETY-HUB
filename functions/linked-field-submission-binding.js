'use strict';

const { decideLinkedProjectAccess } = require('./linked-project-policy');

function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return (prototype === Object.prototype || prototype === null)
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor && Object.hasOwn(descriptor, 'value');
    });
}

// Unwired: the future writer must supply transaction-fresh, trusted-reader facts
// and the server-authenticated actor. This is not a reader, transaction, replay
// receipt, signature or capability. Never assemble identity facts from the body.
function verifyLinkedFieldSubmissionBinding(candidate, facts, serverActorUid) {
  const deny = () => Object.freeze({ allowed: false, code: 'LINKED_FIELD_BINDING_DENIED' });
  try {
    if (typeof serverActorUid !== 'string' || !/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(serverActorUid)
      || facts?.request?.action !== 'employee-field-form-create') return deny();
    const current = decideLinkedProjectAccess(facts);
    if (current.allowed !== true || current.binding.authUid !== serverActorUid
      || !exact(candidate, ['allowed', 'code', 'binding'])
      || candidate.allowed !== true || candidate.code !== current.code
      || !exact(candidate.binding, ['projectId', 'authUid', 'employeeId', 'linkVersion', 'action', 'formKey'])
      || Object.keys(current.binding).some(key => candidate.binding[key] !== current.binding[key])) return deny();
    // Return the newly derived immutable binding, not the caller/provider object.
    return current;
  } catch { return deny(); }
}

module.exports = { verifyLinkedFieldSubmissionBinding };
