'use strict';

function requireEmployeeLinkActivation(mode) {
  if (mode !== 'enabled') {
    const error = new Error('Employee linking is not enabled.');
    error.code = 'failed-precondition';
    throw error;
  }
}

module.exports = { requireEmployeeLinkActivation };
