'use strict';

const { requireEmployeeLinkActivation } = require('./activation-mode');

function createGuardedDispatch({ handlers, readActivationMode }) {
  if (!handlers || typeof readActivationMode !== 'function') throw new Error('Guarded dispatch dependencies are required.');
  return async function dispatch(name, request) {
    if (!request?.auth) {
      const error = new Error('Authentication required.');
      error.code = 'unauthenticated';
      throw error;
    }
    requireEmployeeLinkActivation(readActivationMode());
    return handlers[name](request);
  };
}

module.exports = { createGuardedDispatch };
