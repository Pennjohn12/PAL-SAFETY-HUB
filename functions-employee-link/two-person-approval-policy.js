'use strict';

const ACTION_STATE = Object.freeze({
  approve: 'pending-office-approval',
  revoke: 'active',
  relink: 'revoked'
});

function deny(code) {
  const error = new Error(code);
  error.code = 'permission-denied';
  throw error;
}

function exactUid(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) deny('CREATOR_PROVENANCE_INVALID');
  return value;
}

function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== [...keys].sort().join('|')) deny('CREATOR_PROVENANCE_INVALID');
  return value;
}

function creatorProvenanceForTransition(input) {
  exactKeys(input, ['action', 'actorUid', 'targetUid', 'current']);
  const action = input.action;
  const actorUid = exactUid(input.actorUid);
  const targetUid = exactUid(input.targetUid);
  if (actorUid === targetUid) deny('TWO_PERSON_APPROVAL_DENIED');
  if (action === 'create-pending') {
    if (input.current !== null) deny('CREATOR_PROVENANCE_INVALID');
    return Object.freeze({ creatorUid: actorUid, approvingUid: null });
  }
  if (!Object.hasOwn(ACTION_STATE, action)) deny('CREATOR_PROVENANCE_INVALID');
  const current = exactKeys(input.current, ['authUid', 'creatorUid', 'state']);
  const creatorUid = exactUid(current.creatorUid);
  if (current.authUid !== targetUid || current.state !== ACTION_STATE[action] || creatorUid === targetUid) {
    deny('CREATOR_PROVENANCE_INVALID');
  }
  if (action === 'approve' && actorUid === creatorUid) deny('TWO_PERSON_APPROVAL_DENIED');
  return Object.freeze({ creatorUid, approvingUid: action === 'approve' ? actorUid : null });
}

module.exports = { ACTION_STATE, creatorProvenanceForTransition };
