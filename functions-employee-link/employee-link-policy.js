'use strict';

const { createHash } = require('node:crypto');
const { creatorProvenanceForTransition } = require('./two-person-approval-policy');

const LINK_STATES = Object.freeze(['pending-office-approval', 'active', 'revoked']);
const LINK_ACTIONS = Object.freeze(['create-pending', 'approve', 'revoke', 'relink']);
const POLICY_VERSION = 'employee-link-v1';

function assertExactKeys(value, allowed, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object.`);
  const extras = Object.keys(value).filter(key => !allowed.includes(key));
  if (extras.length) throw new Error(`${label} contains unsupported fields.`);
}

function boundedString(value, label, min, max, pattern) {
  if (typeof value !== 'string') throw new Error(`${label} must be a string.`);
  const clean = value.trim();
  if (clean.length < min || clean.length > max || (pattern && !pattern.test(clean))) {
    throw new Error(`${label} is invalid.`);
  }
  return clean;
}

function canonicalUid(value, label = 'UID') {
  return boundedString(value, label, 1, 128, /^[A-Za-z0-9:_-]+$/);
}

function canonicalEmail(value, label = 'Email') {
  const clean = boundedString(value, label, 3, 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) throw new Error(`${label} is invalid.`);
  return clean;
}

function canonicalEmployeeId(value) {
  return boundedString(value, 'Employee ID', 1, 128, /^[A-Za-z0-9:_-]+$/);
}

function canonicalIntakeId(value) {
  if (value === undefined || value === null || value === '') return '';
  return boundedString(value, 'Intake ID', 1, 128, /^[A-Za-z0-9:_-]+$/);
}

function canonicalReason(value) {
  return boundedString(value, 'Reason', 5, 500, /^[\x20-\x7E]+$/);
}

function canonicalCorrelation(value, label = 'Correlation') {
  return boundedString(value, label, 12, 120, /^[A-Za-z0-9:_-]+$/);
}

function positiveVersion(value, label = 'Version') {
  if (!Number.isInteger(value) || value < 1 || value > Number.MAX_SAFE_INTEGER) {
    throw new Error(`${label} is invalid.`);
  }
  return value;
}

function exactState(value, label = 'State') {
  if (typeof value !== 'string' || !LINK_STATES.includes(value)) throw new Error(`${label} is invalid.`);
  return value;
}

function exactAction(value) {
  if (typeof value !== 'string' || !LINK_ACTIONS.includes(value)) throw new Error('Action is invalid.');
  return value;
}

function exactBoolean(value, label) {
  if (typeof value !== 'boolean') throw new Error(`${label} must be Boolean.`);
  return value;
}

function exactCount(value, label) {
  if (!Number.isInteger(value) || value < 0 || value > 2) throw new Error(`${label} is invalid.`);
  return value;
}

function normalizeAccessFacts(input = {}) {
  assertExactKeys(input, ['auth', 'profile', 'link', 'employee', 'uniqueness', 'expectedVersion'], 'Access facts');
  const auth = input.auth || {};
  const profile = input.profile || {};
  const link = input.link || {};
  const employee = input.employee || {};
  const uniqueness = input.uniqueness || {};
  assertExactKeys(auth, ['uid', 'email', 'emailVerified', 'disabled'], 'Auth facts');
  assertExactKeys(profile, ['uid', 'email', 'accountState', 'disabled'], 'Profile facts');
  assertExactKeys(link, ['authUid', 'authEmailCanonical', 'employeeId', 'intakeId', 'state', 'version',
    'authSnapshotHash', 'employeeSnapshotHash'], 'Link facts');
  assertExactKeys(employee, ['id', 'snapshotHash', 'matchCount', 'intakeMatchCount'], 'Employee facts');
  assertExactKeys(uniqueness, ['known', 'activeLinksForAuth', 'activeLinksForEmployee'], 'Uniqueness facts');
  return {
    auth: {
      uid: canonicalUid(auth.uid, 'Auth UID'),
      email: canonicalEmail(auth.email, 'Auth email'),
      emailVerified: exactBoolean(auth.emailVerified, 'Auth emailVerified'),
      disabled: exactBoolean(auth.disabled, 'Auth disabled')
    },
    profile: {
      uid: canonicalUid(profile.uid, 'Profile UID'),
      email: canonicalEmail(profile.email, 'Profile email'),
      accountState: boundedString(profile.accountState, 'Profile account state', 1, 40, /^[a-z-]+$/),
      disabled: exactBoolean(profile.disabled, 'Profile disabled')
    },
    link: {
      authUid: canonicalUid(link.authUid, 'Link Auth UID'),
      authEmailCanonical: canonicalEmail(link.authEmailCanonical, 'Link Auth email'),
      employeeId: canonicalEmployeeId(link.employeeId),
      intakeId: canonicalIntakeId(link.intakeId),
      state: exactState(link.state, 'Link state'),
      version: positiveVersion(link.version, 'Link version'),
      authSnapshotHash: boundedString(link.authSnapshotHash, 'Auth snapshot', 16, 128, /^[a-f0-9]+$/),
      employeeSnapshotHash: boundedString(link.employeeSnapshotHash, 'Employee snapshot', 16, 128, /^[a-f0-9]+$/)
    },
    employee: {
      id: canonicalEmployeeId(employee.id),
      snapshotHash: boundedString(employee.snapshotHash, 'Employee snapshot', 16, 128, /^[a-f0-9]+$/),
      matchCount: exactCount(employee.matchCount, 'Employee match count'),
      intakeMatchCount: exactCount(employee.intakeMatchCount, 'Intake match count')
    },
    uniqueness: {
      known: exactBoolean(uniqueness.known, 'Uniqueness known'),
      activeLinksForAuth: exactCount(uniqueness.activeLinksForAuth, 'Auth link count'),
      activeLinksForEmployee: exactCount(uniqueness.activeLinksForEmployee, 'Employee link count')
    },
    expectedVersion: positiveVersion(input.expectedVersion, 'Expected version')
  };
}

function decideLinkedIdentityAccess(input = {}) {
  let facts;
  try { facts = normalizeAccessFacts(input); } catch { return { allowed: false, code: 'INVALID_OR_MISSING_FACTS' }; }
  const { auth, profile, link, employee, uniqueness, expectedVersion } = facts;
  if (auth.disabled || !auth.emailVerified) return { allowed: false, code: 'AUTH_NOT_VERIFIED_ACTIVE' };
  if (profile.disabled || profile.accountState !== 'active') return { allowed: false, code: 'PROFILE_NOT_ACTIVE' };
  if (auth.uid !== profile.uid || auth.email !== profile.email) return { allowed: false, code: 'AUTH_PROFILE_MISMATCH' };
  if (link.state !== 'active') return { allowed: false, code: 'LINK_NOT_ACTIVE' };
  if (link.authUid !== auth.uid || link.authEmailCanonical !== auth.email) return { allowed: false, code: 'LINK_AUTH_MISMATCH' };
  if (link.version !== expectedVersion) return { allowed: false, code: 'LINK_VERSION_MISMATCH' };
  if (!uniqueness.known || uniqueness.activeLinksForAuth !== 1 || uniqueness.activeLinksForEmployee !== 1) {
    return { allowed: false, code: 'LINK_UNIQUENESS_UNPROVEN' };
  }
  if (employee.matchCount !== 1 || employee.id !== link.employeeId
      || employee.snapshotHash !== link.employeeSnapshotHash) {
    return { allowed: false, code: 'EMPLOYEE_IDENTITY_MISMATCH' };
  }
  if (link.intakeId && employee.intakeMatchCount !== 1) {
    return { allowed: false, code: 'INTAKE_PROVENANCE_AMBIGUOUS' };
  }
  return {
    allowed: true,
    code: 'LINKED_IDENTITY_ACTIVE',
    linkedIdentity: Object.freeze({ authUid: auth.uid, employeeId: employee.id, linkVersion: link.version })
  };
}

function normalizeTransitionRequest(input = {}) {
  assertExactKeys(input, ['actor', 'target', 'evidence', 'action', 'current', 'expectedCurrentVersion', 'nextVersion',
    'uniquenessKnown', 'activeLinksForAuth', 'activeLinksForEmployee', 'reason', 'correlationId', 'idempotencyKey'],
  'Transition request');
  const actor = input.actor || {};
  const target = input.target || {};
  const evidence = input.evidence || {};
  const current = input.current || null;
  assertExactKeys(actor, ['uid', 'emailVerified', 'disabled', 'activeProfile', 'officeAuthorized'], 'Actor facts');
  assertExactKeys(target, ['authUid', 'authEmailCanonical', 'authEmailVerified', 'authDisabled', 'employeeId',
    'intakeId', 'authSnapshotHash', 'employeeSnapshotHash'], 'Target facts');
  assertExactKeys(evidence, ['authEmailCanonical', 'authSnapshotHash', 'employeeExists', 'employeeId',
    'employeeSnapshotHash', 'employeeMatchCount', 'intakeExists', 'intakeId', 'intakeMatchCount'], 'Evidence facts');
  if (current) assertExactKeys(current, ['state', 'version', 'authUid', 'authEmailCanonical', 'employeeId',
    'intakeId', 'authSnapshotHash', 'employeeSnapshotHash', 'creatorUid', 'approvingUid'], 'Current link');
  const action = exactAction(input.action);
  return {
    actor: {
      uid: canonicalUid(actor.uid, 'Actor UID'),
      emailVerified: exactBoolean(actor.emailVerified, 'Actor emailVerified'),
      disabled: exactBoolean(actor.disabled, 'Actor disabled'),
      activeProfile: exactBoolean(actor.activeProfile, 'Actor activeProfile'),
      officeAuthorized: exactBoolean(actor.officeAuthorized, 'Actor officeAuthorized')
    },
    target: {
      authUid: canonicalUid(target.authUid, 'Target Auth UID'),
      authEmailCanonical: canonicalEmail(target.authEmailCanonical, 'Target Auth email'),
      authEmailVerified: exactBoolean(target.authEmailVerified, 'Target emailVerified'),
      authDisabled: exactBoolean(target.authDisabled, 'Target Auth disabled'),
      employeeId: canonicalEmployeeId(target.employeeId),
      intakeId: canonicalIntakeId(target.intakeId),
      authSnapshotHash: boundedString(target.authSnapshotHash, 'Target Auth snapshot', 16, 128, /^[a-f0-9]+$/),
      employeeSnapshotHash: boundedString(target.employeeSnapshotHash, 'Target employee snapshot', 16, 128, /^[a-f0-9]+$/)
    },
    evidence: {
      authEmailCanonical: canonicalEmail(evidence.authEmailCanonical, 'Evidence Auth email'),
      authSnapshotHash: boundedString(evidence.authSnapshotHash, 'Evidence Auth snapshot', 16, 128, /^[a-f0-9]+$/),
      employeeExists: exactBoolean(evidence.employeeExists, 'Employee exists'),
      employeeId: canonicalEmployeeId(evidence.employeeId),
      employeeSnapshotHash: boundedString(evidence.employeeSnapshotHash, 'Evidence employee snapshot', 16, 128, /^[a-f0-9]+$/),
      employeeMatchCount: exactCount(evidence.employeeMatchCount, 'Evidence employee match count'),
      intakeExists: exactBoolean(evidence.intakeExists, 'Intake exists'),
      intakeId: canonicalIntakeId(evidence.intakeId),
      intakeMatchCount: exactCount(evidence.intakeMatchCount, 'Evidence intake match count')
    },
    action,
    current: current ? {
      state: exactState(current.state, 'Current state'),
      version: positiveVersion(current.version, 'Current version'),
      authUid: canonicalUid(current.authUid, 'Current Auth UID'),
      authEmailCanonical: canonicalEmail(current.authEmailCanonical, 'Current Auth email'),
      employeeId: canonicalEmployeeId(current.employeeId),
      intakeId: canonicalIntakeId(current.intakeId),
      authSnapshotHash: boundedString(current.authSnapshotHash, 'Current Auth snapshot', 16, 128, /^[a-f0-9]+$/),
      employeeSnapshotHash: boundedString(current.employeeSnapshotHash, 'Current employee snapshot', 16, 128, /^[a-f0-9]+$/),
      creatorUid: canonicalUid(current.creatorUid, 'Creator UID'),
      approvingUid: current.approvingUid === null ? null : canonicalUid(current.approvingUid, 'Approving UID')
    } : null,
    expectedCurrentVersion: input.expectedCurrentVersion === 0 ? 0 : positiveVersion(input.expectedCurrentVersion, 'Expected current version'),
    nextVersion: positiveVersion(input.nextVersion, 'Next version'),
    uniquenessKnown: exactBoolean(input.uniquenessKnown, 'Uniqueness known'),
    activeLinksForAuth: exactCount(input.activeLinksForAuth, 'Auth link count'),
    activeLinksForEmployee: exactCount(input.activeLinksForEmployee, 'Employee link count'),
    reason: canonicalReason(input.reason),
    correlationId: canonicalCorrelation(input.correlationId),
    idempotencyKey: canonicalCorrelation(input.idempotencyKey, 'Idempotency key')
  };
}

function requestFingerprint(normalized) {
  const canonical = JSON.stringify({ policyVersion: POLICY_VERSION, ...normalized });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function decideLinkTransition(input = {}) {
  let request;
  try { request = normalizeTransitionRequest(input); } catch { return { allowed: false, code: 'INVALID_REQUEST' }; }
  const { actor, target, evidence, action, current } = request;
  if (!actor.emailVerified || actor.disabled || !actor.activeProfile || !actor.officeAuthorized) {
    return { allowed: false, code: 'ACTOR_NOT_AUTHORIZED' };
  }
  if (actor.uid === target.authUid) return { allowed: false, code: 'SELF_APPROVAL_DENIED' };
  if (!target.authEmailVerified || target.authDisabled) return { allowed: false, code: 'TARGET_AUTH_NOT_ACTIVE' };
  if (evidence.authEmailCanonical !== target.authEmailCanonical
      || evidence.authSnapshotHash !== target.authSnapshotHash) {
    return { allowed: false, code: 'AUTH_EVIDENCE_MISMATCH' };
  }
  if (!evidence.employeeExists || evidence.employeeMatchCount !== 1
      || evidence.employeeId !== target.employeeId
      || evidence.employeeSnapshotHash !== target.employeeSnapshotHash) {
    return { allowed: false, code: 'EMPLOYEE_EVIDENCE_MISMATCH' };
  }
  if (target.intakeId
      && (!evidence.intakeExists || evidence.intakeMatchCount !== 1 || evidence.intakeId !== target.intakeId)) {
    return { allowed: false, code: 'INTAKE_EVIDENCE_MISMATCH' };
  }
  if (!target.intakeId && (evidence.intakeExists || evidence.intakeId || evidence.intakeMatchCount !== 0)) {
    return { allowed: false, code: 'UNEXPECTED_INTAKE_EVIDENCE' };
  }
  if (!request.uniquenessKnown) return { allowed: false, code: 'UNIQUENESS_UNKNOWN' };
  if (request.nextVersion !== request.expectedCurrentVersion + 1) return { allowed: false, code: 'VERSION_SEQUENCE_INVALID' };
  if ((current?.version || 0) !== request.expectedCurrentVersion) return { allowed: false, code: 'STALE_VERSION' };
  if (current && (current.authUid !== target.authUid
      || current.authEmailCanonical !== target.authEmailCanonical
      || current.employeeId !== target.employeeId
      || current.intakeId !== target.intakeId
      || current.authSnapshotHash !== target.authSnapshotHash
      || current.employeeSnapshotHash !== target.employeeSnapshotHash)) {
    return { allowed: false, code: 'CURRENT_LINK_IDENTITY_MISMATCH' };
  }
  let provenance;
  try {
    provenance = creatorProvenanceForTransition({ action, actorUid: actor.uid, targetUid: target.authUid,
      current: current ? { authUid: current.authUid, creatorUid: current.creatorUid, state: current.state } : null });
  } catch (error) { return { allowed: false, code: error.message }; }
  const valid = (action === 'create-pending' && !current && request.expectedCurrentVersion === 0
      && request.activeLinksForAuth === 0 && request.activeLinksForEmployee === 0)
    || (action === 'approve' && current?.state === 'pending-office-approval'
      && request.activeLinksForAuth === 0 && request.activeLinksForEmployee === 0)
    || (action === 'revoke' && current?.state === 'active'
      && request.activeLinksForAuth === 1 && request.activeLinksForEmployee === 1)
    || (action === 'relink' && current?.state === 'revoked'
      && request.activeLinksForAuth === 0 && request.activeLinksForEmployee === 0);
  if (!valid) return { allowed: false, code: 'TRANSITION_DENIED' };
  const nextState = action === 'create-pending' ? 'pending-office-approval'
    : action === 'revoke' ? 'revoked' : action === 'approve' || action === 'relink' ? 'active' : '';
  return { allowed: true, code: 'TRANSITION_ALLOWED', nextState, nextVersion: request.nextVersion,
    creatorUid: provenance.creatorUid,
    approvingUid: action === 'approve' ? provenance.approvingUid : current?.approvingUid ?? null,
    fingerprint: requestFingerprint(request) };
}

function decideIdempotentRequest({ request, stored, expectedLockVersion } = {}) {
  let normalized;
  try {
    normalized = normalizeTransitionRequest(request);
    assertExactKeys(stored, ['fingerprint', 'status', 'lockVersion', 'resultCode'], 'Stored operation');
    boundedString(stored.fingerprint, 'Stored fingerprint', 64, 64, /^[a-f0-9]{64}$/);
    if (!['pending', 'completed'].includes(stored.status)) throw new Error('Stored status is invalid.');
    positiveVersion(stored.lockVersion, 'Stored lock version');
    positiveVersion(expectedLockVersion, 'Expected lock version');
    boundedString(stored.resultCode, 'Stored result', 2, 40, /^[A-Z0-9_-]+$/);
  } catch { return { allowed: false, code: 'INVALID_OPERATION_STATE' }; }
  const fingerprint = requestFingerprint(normalized);
  if (stored.fingerprint !== fingerprint) return { allowed: false, code: 'IDEMPOTENCY_MISMATCH' };
  if (stored.lockVersion !== expectedLockVersion) return { allowed: false, code: 'LOCK_VERSION_MISMATCH' };
  if (stored.status === 'completed') {
    return { allowed: true, code: 'REPLAY_COMPLETED', storedResult: stored.resultCode, fingerprint };
  }
  return { allowed: true, code: 'RESUME_EXACT_PENDING', fingerprint };
}

function maskIdentifier(value) {
  const clean = boundedString(value, 'Identifier', 1, 254);
  if (clean.length <= 5) return `${clean[0]}***`;
  return `${clean.slice(0, 3)}***${clean.slice(-2)}`;
}

function shapeAudit({ action, result, actorUid, targetAuthUid, employeeId, oldState, newState,
  oldVersion, newVersion, correlationId } = {}) {
  return Object.freeze({
    policyVersion: POLICY_VERSION,
    action: exactAction(action),
    result: boundedString(result, 'Result', 2, 40, /^[A-Z0-9_-]+$/),
    actor: maskIdentifier(canonicalUid(actorUid, 'Actor UID')),
    target: maskIdentifier(canonicalUid(targetAuthUid, 'Target Auth UID')),
    employee: maskIdentifier(canonicalEmployeeId(employeeId)),
    oldState: oldState === 'none' ? 'none' : exactState(oldState, 'Old state'),
    newState: exactState(newState, 'New state'),
    oldVersion: oldVersion === 0 ? 0 : positiveVersion(oldVersion, 'Old version'),
    newVersion: positiveVersion(newVersion, 'New version'),
    correlationId: canonicalCorrelation(correlationId)
  });
}

module.exports = {
  LINK_ACTIONS,
  LINK_STATES,
  POLICY_VERSION,
  canonicalEmail,
  decideIdempotentRequest,
  decideLinkTransition,
  decideLinkedIdentityAccess,
  normalizeAccessFacts,
  normalizeTransitionRequest,
  requestFingerprint,
  shapeAudit
};
