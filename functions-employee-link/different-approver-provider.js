'use strict';

const { operationId } = require('./employee-link-transaction-adapter');
const { creatorProvenanceForTransition } = require('./two-person-approval-policy');

const CONTEXTS = Object.freeze({ direct: 'direct-approve', recovery: 'approve-recovery' });
const BASE_KEYS = Object.freeze(['authUid', 'authEmailCanonical', 'employeeId', 'intakeId', 'state', 'version',
  'authSnapshotHash', 'employeeSnapshotHash', 'creatorUid', 'approvingUid', 'lockVersion']);

function fixedDenial() {
  const error = new Error('Different creator and approver are required.');
  error.code = 'permission-denied';
  throw error;
}
function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join('|') === [...keys].sort().join('|');
}
function validUid(value) { return typeof value === 'string' && /^[A-Za-z0-9:_-]{1,128}$/.test(value); }
function validIntake(value) { return value === '' || validUid(value); }
function validEmail(value) {
  return typeof value === 'string' && value.length >= 3 && value.length <= 254
    && value === value.trim().toLowerCase() && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}
function validHash(value) { return typeof value === 'string' && /^[a-f0-9]{16,128}$/.test(value); }
function validVersion(value) { return Number.isSafeInteger(value) && value > 0; }
function validIdempotency(value) {
  return typeof value === 'string' && value.length >= 12 && value.length <= 120
    && /^[A-Za-z0-9:_-]+$/.test(value);
}

function validBaseLink(link, targetUid) {
  return link.authUid === targetUid && validUid(link.authUid) && validEmail(link.authEmailCanonical)
    && validUid(link.employeeId) && validIntake(link.intakeId) && link.state === 'pending-office-approval'
    && validVersion(link.version) && validHash(link.authSnapshotHash) && validHash(link.employeeSnapshotHash)
    && validUid(link.creatorUid) && validVersion(link.lockVersion);
}

function createDifferentApproverProvider({ readLink }) {
  if (typeof readLink !== 'function') throw new Error('Different-approver link reader is required.');
  return async function requireDifferentApprover(request, context) {
    try {
      const actorUid = request?.auth?.uid;
      const targetUid = request?.data?.targetAuthUid;
      if (!validUid(actorUid) || !validUid(targetUid) || actorUid === targetUid
          || !Object.values(CONTEXTS).includes(context)) fixedDenial();
      const recovery = context === CONTEXTS.recovery;
      if ((!recovery && request?.data?.action !== undefined)
          || (recovery && (request?.data?.action !== 'approve'
            || !validIdempotency(request?.data?.idempotencyKey)))) fixedDenial();

      let link;
      try { link = await readLink(targetUid); } catch { fixedDenial(); }
      if (recovery) {
        if (!exactKeys(link, [...BASE_KEYS, 'operationLock']) || !validBaseLink(link, targetUid)
            || link.approvingUid !== actorUid
            || !exactKeys(link.operationLock, ['operationId', 'lockVersion'])
            || link.operationLock.operationId !== operationId(actorUid, request.data.idempotencyKey)
            || link.operationLock.lockVersion !== link.lockVersion) fixedDenial();
      } else if (!exactKeys(link, BASE_KEYS) || !validBaseLink(link, targetUid) || link.approvingUid !== null) {
        fixedDenial();
      }
      const decision = creatorProvenanceForTransition({ action: 'approve', actorUid, targetUid,
        current: { authUid: link.authUid, creatorUid: link.creatorUid, state: link.state } });
      if (decision.approvingUid !== actorUid || decision.creatorUid !== link.creatorUid) fixedDenial();
      return Object.freeze({ allowed: true });
    } catch { fixedDenial(); }
  };
}

module.exports = { CONTEXTS, createDifferentApproverProvider };
