'use strict';

const { canonicalEmail } = require('./employee-link-policy');
const ID = /^[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const HASH = /^[a-f0-9]{16,128}(?![\s\S])/;
const LINK_KEYS = ['authUid', 'authEmailCanonical', 'employeeId', 'intakeId', 'state', 'version',
  'authSnapshotHash', 'employeeSnapshotHash', 'creatorUid', 'approvingUid', 'lockVersion'];
const CLAIM_KEYS = ['employeeId', 'authUid', 'creatorUid', 'approvingUid', 'state', 'version', 'lockVersion'];

function requireValue(ok) { if (!ok) throw new Error('LINKED_IDENTITY_PAIR_DENIED'); }
function exactCopy(value, keys) {
  requireValue(value && typeof value === 'object' && !Array.isArray(value));
  requireValue([Object.prototype, null].includes(Object.getPrototypeOf(value)));
  const own = Reflect.ownKeys(value);
  requireValue(own.length === keys.length && own.every(key => keys.includes(key)));
  const copy = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireValue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value'));
    copy[key] = descriptor.value;
  }
  return copy;
}
function id(value) { return typeof value === 'string' && ID.test(value); }
function version(value) { return Number.isSafeInteger(value) && value > 0; }

// Unwired projection, not a datastore reader or access grant. A future trusted
// transaction must read the exact UID link and exact employee claim IDs, then
// invoke this before discarding stored provenance/lock fields. In-flight records
// carry operationLock and fail the exact completed-record schemas even if their
// state says active. Never strip that field and retry this projection.
function projectUnlockedLinkedIdentity(input) {
  const deny = () => Object.freeze({ allowed: false, code: 'LINKED_IDENTITY_PAIR_DENIED' });
  try {
    const envelope = exactCopy(input, ['actorUid', 'linkDocumentId', 'claimDocumentId', 'link', 'claim']);
    const link = exactCopy(envelope.link, LINK_KEYS), claim = exactCopy(envelope.claim, CLAIM_KEYS);
    requireValue(id(envelope.actorUid) && envelope.linkDocumentId === envelope.actorUid
      && envelope.claimDocumentId === link.employeeId);
    requireValue(id(link.authUid) && id(link.employeeId) && id(link.creatorUid) && id(link.approvingUid)
      && (link.intakeId === '' || id(link.intakeId))
      && typeof link.authEmailCanonical === 'string' && canonicalEmail(link.authEmailCanonical) === link.authEmailCanonical
      && typeof link.authSnapshotHash === 'string' && HASH.test(link.authSnapshotHash)
      && typeof link.employeeSnapshotHash === 'string' && HASH.test(link.employeeSnapshotHash)
      && version(link.version) && version(link.lockVersion)
      && link.state === 'active' && link.authUid === envelope.actorUid);
    for (const key of CLAIM_KEYS) requireValue(claim[key] === link[key]);
    // Match the accepted no-self/two-person link-creation and approval design.
    requireValue(link.creatorUid !== link.approvingUid && link.creatorUid !== link.authUid
      && link.approvingUid !== link.authUid);
    const projected = {};
    for (const key of ['authUid', 'authEmailCanonical', 'employeeId', 'intakeId', 'state', 'version',
      'authSnapshotHash', 'employeeSnapshotHash']) projected[key] = link[key];
    return Object.freeze({ allowed: true, code: 'LINKED_IDENTITY_PAIR_PROJECTED',
      link: Object.freeze(projected), lockVersion: link.lockVersion });
  } catch { return deny(); }
}

module.exports = { projectUnlockedLinkedIdentity };
