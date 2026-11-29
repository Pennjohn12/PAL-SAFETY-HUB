'use strict';

const SAFE_MESSAGES = Object.freeze({
  unauthenticated: 'Authentication required.',
  'invalid-argument': 'Employee-link request is invalid.',
  'permission-denied': 'Employee-link action denied.',
  'failed-precondition': 'Employee-link state is not eligible.',
  'already-exists': 'Employee-link operation conflicts with existing state.',
  aborted: 'Employee-link operation was safely aborted.'
});

function safeCallableError(error) {
  const code = Object.hasOwn(SAFE_MESSAGES, error?.code) ? error.code : 'internal';
  const message = SAFE_MESSAGES[code] || 'Employee-link operation failed.';
  return Object.freeze({ code, message });
}

module.exports = { safeCallableError };
