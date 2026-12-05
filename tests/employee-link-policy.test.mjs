import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const policy = require('../functions/employee-link-policy.js');
const hash = '0123456789abcdef0123456789abcdef';

const access = () => ({
  auth: { uid: 'auth-1', email: 'Employee@Example.com', emailVerified: true, disabled: false },
  profile: { uid: 'auth-1', email: 'employee@example.com', accountState: 'active', disabled: false },
  link: { authUid: 'auth-1', authEmailCanonical: 'employee@example.com', employeeId: 'employee-1', intakeId: 'intake-1',
    state: 'active', version: 3, authSnapshotHash: hash, employeeSnapshotHash: hash },
  employee: { id: 'employee-1', snapshotHash: hash, matchCount: 1, intakeMatchCount: 1 },
  uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 3
});

test('active exact server-derived link yields only bounded linked identity', () => {
  assert.deepEqual(policy.decideLinkedIdentityAccess(access()), {
    allowed: true, code: 'LINKED_IDENTITY_ACTIVE',
    linkedIdentity: { authUid: 'auth-1', employeeId: 'employee-1', linkVersion: 3 }
  });
});

test('access fails closed for every denial and compatibility row', () => {
  const cases = [
    ['unverified', x => { x.auth.emailVerified = false; }],
    ['email change', x => { x.auth.email = 'changed@example.com'; }],
    ['duplicate employee', x => { x.employee.matchCount = 2; }],
    ['duplicate intake', x => { x.employee.intakeMatchCount = 2; }],
    ['dual auth claims', x => { x.uniqueness.activeLinksForAuth = 2; }],
    ['dual employee claims', x => { x.uniqueness.activeLinksForEmployee = 2; }],
    ['unknown uniqueness', x => { x.uniqueness.known = false; }],
    ['revoked', x => { x.link.state = 'revoked'; }],
    ['pending', x => { x.link.state = 'pending-office-approval'; }],
    ['disabled auth', x => { x.auth.disabled = true; }],
    ['disabled profile', x => { x.profile.disabled = true; }],
    ['pending profile', x => { x.profile.accountState = 'role-change-pending'; }],
    ['stale version', x => { x.expectedVersion = 2; }],
    ['cross employee redirect', x => { x.employee.id = 'employee-2'; }],
    ['employee replacement', x => { x.employee.snapshotHash = 'abcdef0123456789abcdef0123456789'; }],
    ['legacy unlinked', x => { delete x.link.state; }]
  ];
  for (const [name, mutate] of cases) {
    const input = structuredClone(access()); mutate(input);
    assert.equal(policy.decideLinkedIdentityAccess(input).allowed, false, name);
  }
});

const transition = (action = 'create-pending') => ({
  actor: { uid: 'office-1', emailVerified: true, disabled: false, activeProfile: true, officeAuthorized: true },
  target: { authUid: 'auth-1', authEmailCanonical: 'employee@example.com', authEmailVerified: true, authDisabled: false,
    employeeId: 'employee-1', intakeId: 'intake-1', authSnapshotHash: hash, employeeSnapshotHash: hash },
  evidence: { authEmailCanonical: 'employee@example.com', authSnapshotHash: hash, employeeExists: true,
    employeeId: 'employee-1', employeeSnapshotHash: hash, employeeMatchCount: 1, intakeExists: true,
    intakeId: 'intake-1', intakeMatchCount: 1 },
  action, current: null, expectedCurrentVersion: 0, nextVersion: 1, uniquenessKnown: true,
  activeLinksForAuth: 0, activeLinksForEmployee: 0, reason: 'Office approved identity review',
  correlationId: 'PAL_LINK_CORRELATION_001', idempotencyKey: 'PAL_LINK_IDEMPOTENCY_001'
});

const currentLink = (state, version) => ({ state, version, authUid: 'auth-1',
  authEmailCanonical: 'employee@example.com', employeeId: 'employee-1', intakeId: 'intake-1',
  authSnapshotHash: hash, employeeSnapshotHash: hash, creatorUid: 'office-creator', approvingUid: null });

test('transition matrix permits only explicit versioned Office decisions', () => {
  const create = transition();
  assert.equal(policy.decideLinkTransition(create).nextState, 'pending-office-approval');
  const approve = { ...transition('approve'), current: currentLink('pending-office-approval', 1),
    expectedCurrentVersion: 1, nextVersion: 2 };
  assert.equal(policy.decideLinkTransition(approve).nextState, 'active');
  assert.equal(policy.decideLinkTransition(approve).creatorUid, 'office-creator');
  assert.equal(policy.decideLinkTransition(approve).approvingUid, 'office-1');
  const revoke = { ...transition('revoke'), current: currentLink('active', 2), expectedCurrentVersion: 2, nextVersion: 3,
    activeLinksForAuth: 1, activeLinksForEmployee: 1 };
  assert.equal(policy.decideLinkTransition(revoke).nextState, 'revoked');
  const relink = { ...transition('relink'), current: currentLink('revoked', 3), expectedCurrentVersion: 3, nextVersion: 4 };
  assert.equal(policy.decideLinkTransition(relink).nextState, 'active');
});

test('approval rejects creator self-approval and missing or changed provenance', () => {
  const approve = { ...transition('approve'), current: currentLink('pending-office-approval', 1),
    expectedCurrentVersion: 1, nextVersion: 2 };
  assert.equal(policy.decideLinkTransition({ ...approve, actor: { ...approve.actor, uid: 'office-creator' } }).code,
    'TWO_PERSON_APPROVAL_DENIED');
  const missing = structuredClone(approve); delete missing.current.creatorUid;
  assert.equal(policy.decideLinkTransition(missing).code, 'INVALID_REQUEST');
  const changed = structuredClone(approve); changed.current.creatorUid = changed.target.authUid;
  assert.equal(policy.decideLinkTransition(changed).code, 'CREATOR_PROVENANCE_INVALID');
});

test('transition rejects unauthorized actor, self approval, stale state, ambiguity, and silent repair', () => {
  const cases = [
    x => { x.actor.emailVerified = false; }, x => { x.actor.disabled = true; },
    x => { x.actor.activeProfile = false; }, x => { x.actor.officeAuthorized = false; },
    x => { x.actor.uid = x.target.authUid; }, x => { x.target.authEmailVerified = false; },
    x => { x.target.authDisabled = true; }, x => { x.uniquenessKnown = false; },
    x => { x.evidence.employeeMatchCount = 2; }, x => { x.evidence.intakeMatchCount = 2; },
    x => { x.evidence.intakeExists = false; }, x => { x.evidence.authEmailCanonical = 'changed@example.com'; },
    x => { x.evidence.authSnapshotHash = 'abcdef0123456789abcdef0123456789'; },
    x => { x.evidence.employeeSnapshotHash = 'abcdef0123456789abcdef0123456789'; },
    x => { x.activeLinksForEmployee = 1; }, x => { x.nextVersion = 2; },
    x => { x.action = 'unknown'; }, x => { x.current = { ...currentLink('active', 1), authUid: 'other' }; x.expectedCurrentVersion = 1; x.nextVersion = 2; }
  ];
  for (const mutate of cases) {
    const input = structuredClone(transition()); mutate(input);
    assert.equal(policy.decideLinkTransition(input).allowed, false);
  }
});

test('idempotency fingerprint binds the full normalized request', () => {
  const base = policy.normalizeTransitionRequest(transition());
  const same = policy.normalizeTransitionRequest(structuredClone(transition()));
  assert.equal(policy.requestFingerprint(base), policy.requestFingerprint(same));
  for (const mutate of [
    x => { x.actor.uid = 'office-2'; }, x => { x.target.authUid = 'auth-2'; },
    x => { x.target.employeeId = 'employee-2'; }, x => { x.action = 'relink'; },
    x => { x.target.authEmailCanonical = 'changed@example.com'; }, x => { x.target.intakeId = 'intake-2'; },
    x => { x.target.authSnapshotHash = 'abcdef0123456789abcdef0123456789'; },
    x => { x.target.employeeSnapshotHash = 'abcdef0123456789abcdef0123456789'; },
    x => { x.evidence.employeeMatchCount = 2; }, x => { x.evidence.intakeMatchCount = 2; },
    x => { x.uniquenessKnown = false; }, x => { x.activeLinksForAuth = 1; },
    x => { x.expectedCurrentVersion = 1; }, x => { x.nextVersion = 2; },
    x => { x.reason = 'A different reviewed reason'; }, x => { x.correlationId = 'PAL_LINK_CORRELATION_002'; },
    x => { x.idempotencyKey = 'PAL_LINK_IDEMPOTENCY_002'; }
  ]) {
    const changed = structuredClone(transition()); mutate(changed);
    assert.notEqual(policy.requestFingerprint(base), policy.requestFingerprint(policy.normalizeTransitionRequest(changed)));
  }
  assert.match(policy.requestFingerprint(base), /^[a-f0-9]{64}$/);
  const canonicalCase = structuredClone(transition());
  canonicalCase.target.authEmailCanonical = 'EMPLOYEE@EXAMPLE.COM';
  canonicalCase.evidence.authEmailCanonical = 'Employee@Example.Com';
  assert.equal(policy.requestFingerprint(base),
    policy.requestFingerprint(policy.normalizeTransitionRequest(canonicalCase)));
});

test('later transitions cannot replace stored pending or active identity evidence', () => {
  for (const actionState of [['approve', 'pending-office-approval'], ['revoke', 'active'], ['relink', 'revoked']]) {
    const [action, state] = actionState;
    for (const mutate of [
      x => { x.target.authEmailCanonical = 'changed@example.com'; x.evidence.authEmailCanonical = 'changed@example.com'; },
      x => { x.target.intakeId = 'intake-2'; x.evidence.intakeId = 'intake-2'; },
      x => { x.target.authSnapshotHash = 'abcdef0123456789abcdef0123456789'; x.evidence.authSnapshotHash = x.target.authSnapshotHash; },
      x => { x.target.employeeSnapshotHash = 'abcdef0123456789abcdef0123456789'; x.evidence.employeeSnapshotHash = x.target.employeeSnapshotHash; }
    ]) {
      const input = transition(action);
      input.current = currentLink(state, 1);
      input.expectedCurrentVersion = 1;
      input.nextVersion = 2;
      if (action === 'revoke') { input.activeLinksForAuth = 1; input.activeLinksForEmployee = 1; }
      mutate(input);
      assert.equal(policy.decideLinkTransition(input).code, 'CURRENT_LINK_IDENTITY_MISMATCH', action);
    }
  }
});

test('completed duplicates replay only the exact stored result and pending retries require the same lock', () => {
  const request = transition();
  const fingerprint = policy.requestFingerprint(policy.normalizeTransitionRequest(request));
  const stored = { fingerprint, status: 'completed', lockVersion: 1, resultCode: 'LINK_PENDING' };
  assert.deepEqual(policy.decideIdempotentRequest({ request, stored, expectedLockVersion: 1 }), {
    allowed: true, code: 'REPLAY_COMPLETED', storedResult: 'LINK_PENDING', fingerprint
  });
  assert.equal(policy.decideIdempotentRequest({ request: { ...request, reason: 'Different reviewed reason' }, stored,
    expectedLockVersion: 1 }).code, 'IDEMPOTENCY_MISMATCH');
  assert.equal(policy.decideIdempotentRequest({ request, stored, expectedLockVersion: 2 }).code, 'LOCK_VERSION_MISMATCH');
  assert.equal(policy.decideIdempotentRequest({ request, stored: { ...stored, status: 'pending' }, expectedLockVersion: 1 }).code,
    'RESUME_EXACT_PENDING');
  assert.equal(policy.decideIdempotentRequest({ request, stored: { ...stored, fingerprint: 'not-a-digest' },
    expectedLockVersion: 1 }).code, 'INVALID_OPERATION_STATE');
});

test('maximum bounded request remains resumable with a fixed digest', () => {
  const request = transition();
  request.actor.uid = 'a'.repeat(128);
  request.target.authUid = 'b'.repeat(128);
  request.target.employeeId = 'c'.repeat(128);
  request.evidence.employeeId = request.target.employeeId;
  request.target.intakeId = 'd'.repeat(128);
  request.evidence.intakeId = request.target.intakeId;
  request.reason = 'R'.repeat(500);
  request.correlationId = 'e'.repeat(120);
  request.idempotencyKey = 'f'.repeat(120);
  const fingerprint = policy.requestFingerprint(policy.normalizeTransitionRequest(request));
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  assert.equal(policy.decideIdempotentRequest({ request,
    stored: { fingerprint, status: 'pending', lockVersion: 1, resultCode: 'PENDING' },
    expectedLockVersion: 1 }).code, 'RESUME_EXACT_PENDING');
});

test('audit is deterministic, bounded, masked, and excludes sensitive payload fields', () => {
  const input = { action: 'approve', result: 'ALLOWED', actorUid: 'office-12345', targetAuthUid: 'auth-12345',
    employeeId: 'employee-12345', oldState: 'pending-office-approval', newState: 'active', oldVersion: 1,
    newVersion: 2, correlationId: 'PAL_LINK_CORRELATION_001', token: 'secret', url: 'https://example.com', payload: {} };
  const first = policy.shapeAudit(input);
  assert.deepEqual(first, policy.shapeAudit(input));
  assert.deepEqual(Object.keys(first), ['policyVersion','action','result','actor','target','employee','oldState','newState','oldVersion','newVersion','correlationId']);
  assert.doesNotMatch(JSON.stringify(first), /secret|https|token|payload|certification|intake content/i);
  assert.match(first.actor, /\*\*\*/);
});

test('schema rejects malformed and implicit facts rather than defaulting', () => {
  for (const mutate of [
    x => { x.auth.email = 'bad'; }, x => { x.auth.emailVerified = 'true'; },
    x => { x.link.state = 'enabled'; }, x => { x.link.version = 0; },
    x => { x.employee.matchCount = -1; }, x => { x.uniqueness.known = null; },
    x => { x.auth.browserClaim = 'trusted'; }, x => { x.unreviewedFallback = true; }
  ]) {
    const input = structuredClone(access()); mutate(input);
    assert.equal(policy.decideLinkedIdentityAccess(input).code, 'INVALID_OR_MISSING_FACTS');
  }
});

test('current email and UID authority sites have explicit Package 8 dispositions', () => {
  const files = {
    backend: fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8'),
    firestore: fs.readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8'),
    storage: fs.readFileSync(new URL('../storage.rules', import.meta.url), 'utf8'),
    client: fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8')
  };
  const inventory = [
    ['backend', 'accountUid', 1, 'replace-with-active-link'],
    ['backend', 'memberUids', 3, 'replace-with-link-plus-project-policy'],
    ['backend', 'memberEmails', 3, 'remove-authority'],
    ['backend', 'foremanUids', 2, 'replace-with-link-plus-project-policy'],
    ['backend', 'foremanEmails', 2, 'remove-authority'],
    ['backend', 'assignedProjectIds', 2, 'replace-with-link-plus-project-policy'],
    ['backend', 'newHireIntakes', 3, 'remove-email-authority-and-newest-fallback'],
    ['backend', 'intakes.sort(', 1, 'remove-newest-fallback'],
    ['backend', 'exports.submitEmployeeFieldForm = onCall', 1, 'require-link-plus-project-policy'],
    ['firestore', 'memberUids', 4, 'future-link-project-migration-gate'],
    ['firestore', 'memberEmails', 3, 'remove-authority'],
    ['firestore', 'foremanUids', 2, 'future-link-project-migration-gate'],
    ['firestore', 'foremanEmails', 2, 'remove-authority'],
    ['firestore', 'newHireIntakes', 1, 'future-link-data-gate'],
    ['storage', 'memberUids', 2, 'future-link-project-migration-gate'],
    ['storage', 'memberEmails', 2, 'remove-authority'],
    ['storage', 'foremanUids', 2, 'future-link-project-migration-gate'],
    ['storage', 'foremanEmails', 2, 'remove-authority'],
    ['storage', 'newHireIntakes', 2, 'future-link-data-gate'],
    ['client', 'memberUids', 10, 'display-only-or-remove-browser-write'],
    ['client', 'memberEmails', 12, 'display-only-or-remove-browser-authority'],
    ['client', 'foremanUids', 12, 'display-only-or-remove-browser-write'],
    ['client', 'foremanEmails', 12, 'display-only-or-remove-browser-authority'],
    ['client', 'assignedProjectIds', 8, 'display-only-or-future-migration-gate'],
    ['client', 'newHireIntakes', 20, 'office-workflow-only-no-identity-authority']
  ];
  for (const [file, marker, expectedCount, disposition] of inventory) {
    const actualCount = files[file].split(marker).length - 1;
    assert.equal(actualCount, expectedCount, `${file}:${marker} occurrence drift`);
    assert.match(disposition, /^(remove|replace|require|future|display|office)-/);
  }
});

test('linked identity is necessary but not sufficient for project authorization', () => {
  const decision = policy.decideLinkedIdentityAccess(access());
  assert.equal(decision.allowed, true);
  assert.equal('projectId' in decision.linkedIdentity, false);
  assert.equal('projectAuthorized' in decision.linkedIdentity, false);
});
