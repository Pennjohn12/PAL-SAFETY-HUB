import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { MAX_ATTEMPTS, OPERATION_TTL_SECONDS, authorizePrivilegedFactorChange, derivePrivilegedFactorOperationId } =
  require('../functions/privileged-factor-recovery-policy.js');
const now = 2_000_000_000;
const factor = (uid = 'factor-1', factorId = 'totp') => ({ uid, factorId });
const principal = (uid = 'admin-1', role = 'admin', overrides = {}) => ({ uid, authUid: uid, role,
  accessLevel: role, accountState: 'active', profileDisabled: false, authDisabled: false, emailVerified: true,
  authAgeSeconds: 60, sessionRevoked: false, sessionFactor: factor(`${uid}-session`),
  currentEnrollments: [factor(`${uid}-session`)], ...overrides });
const subject = (overrides = {}) => ({ uid: 'admin-target', authUid: 'admin-target', role: 'admin',
  accessLevel: 'admin', accountState: 'active', profileDisabled: false, authDisabled: false, emailVerified: true,
  currentEnrollments: [factor('old-factor')], operationLock: null, ...overrides });
const selfPrincipal = (factors = [factor('old-factor')], overrides = {}) => principal('admin-target', 'admin', {
  sessionFactor: factors[0], currentEnrollments: factors, ...overrides });
function requestFor(action = 'replace', subjectValue = subject(), overrides = {}) {
  const draft = { idempotencyKey: 'PAL_FACTOR_CHANGE_1234', oldFactorUid: 'old-factor',
    newFactor: factor('new-factor'), ...overrides };
  const operationId = derivePrivilegedFactorOperationId({ subjectUid: subjectValue.uid,
    subjectRole: subjectValue.role, subjectAccessLevel: subjectValue.accessLevel, action,
    oldFactorUid: draft.oldFactorUid, newFactor: draft.newFactor, beforeFactors: subjectValue.currentEnrollments,
    idempotencyKey: draft.idempotencyKey });
  return { operationId, ...draft };
}
const request = (overrides = {}) => requestFor('replace', subject(), overrides);
function approval(uid, requestValue, action, overrides = {}) {
  return { admin: principal(uid), operationId: requestValue.operationId,
    requestFingerprint: requestValue.operationId, subjectUid: 'admin-target', action,
    approvedAt: now - 30, ...overrides };
}
function base(overrides = {}) {
  const action = overrides.action || 'replace';
  const subjectValue = overrides.subject || subject();
  const requestValue = overrides.request || requestFor(action, subjectValue);
  return { mode: 'new', action, now, subject: subjectValue, actor: selfPrincipal(), approvals: [],
    request: requestValue, operation: null, audit: null, ...overrides };
}
const denied = error => {
  assert.equal(error.code, 'permission-denied');
  assert.equal(error.message, 'Privileged factor change denied.');
  return true;
};
function emergency(action = 'lost-factor-recovery', overrides = {}) {
  const subjectValue = overrides.subject || subject();
  const requestValue = overrides.request || requestFor(action, subjectValue);
  const approvals = overrides.approvals || [approval('admin-1', requestValue, action), approval('admin-2', requestValue, action)];
  return base({ action, subject: subjectValue, request: requestValue, actor: null, approvals, ...overrides });
}
function resumed(prepared, overrides = {}) {
  const recovery = ['lost-factor-recovery', 'emergency-recovery'].includes(prepared.operation.action);
  const requestValue = { operationId: prepared.operation.operationId, idempotencyKey: prepared.operation.idempotencyKey,
    oldFactorUid: prepared.operation.oldFactorUid, newFactor: prepared.operation.newFactor };
  return base({ mode: 'resume', action: prepared.operation.action, actor: recovery ? null : selfPrincipal(),
    approvals: recovery ? [approval('admin-1', requestValue, prepared.operation.action),
      approval('admin-2', requestValue, prepared.operation.action)] : [], request: requestValue,
    operation: prepared.operation, audit: prepared.audit,
    subject: subject({ accountState: recovery ? 'factor-recovery-pending' : 'active',
      profileDisabled: recovery, authDisabled: recovery,
      operationLock: { operationId: prepared.operation.operationId, version: 1 } }), ...overrides });
}

test('ordinary enrollment replacement and removal require the subject current fresh MFA', () => {
  const cases = [
    base({ action: 'enroll', request: requestFor('enroll', subject(), { oldFactorUid: '' }) }),
    base(),
    base({ action: 'remove', subject: subject({ currentEnrollments: [factor('old-factor'), factor('spare-factor')] }),
      actor: selfPrincipal([factor('old-factor'), factor('spare-factor')]),
      request: requestFor('remove', subject({ currentEnrollments: [factor('old-factor'), factor('spare-factor')] }),
        { newFactor: null }) })
  ];
  for (const candidate of cases) assert.equal(authorizePrivilegedFactorChange(candidate).allowed, true);
  for (const changed of [{ authAgeSeconds: 301 }, { sessionRevoked: true }, { role: 'employee', accessLevel: 'employee' },
    { currentEnrollments: [factor('different')] }]) {
    assert.throws(() => authorizePrivilegedFactorChange(base({ actor: selfPrincipal([factor('old-factor')], changed) })), denied);
  }
});

test('replacement always verifies and adds the new factor before removing the old factor', () => {
  const prepared = authorizePrivilegedFactorChange(base());
  assert.deepEqual(prepared.steps, ['verify-and-add-new-factor', 'remove-old-factor', 'revoke-sessions', 'complete-operation']);
  assert.equal(prepared.operation.expiresAt - prepared.operation.createdAt, OPERATION_TTL_SECONDS);
  assert.equal(prepared.operation.maxAttempts, MAX_ATTEMPTS);
  assert.equal(prepared.operation.attempts, 1);
  assert.deepEqual(prepared.attemptClaim, { operationId: prepared.operation.operationId, version: 1,
    expectedAttempts: 0, nextAttempt: 1 });
  assert.equal(prepared.operation.revokeRequired, true);
});

test('factor ordering is locale-independent for mixed-case UIDs', () => {
  const upper = factor('B-factor');
  const lower = factor('a-factor');
  const mixedSubject = subject({ currentEnrollments: [upper] });
  const candidate = base({ subject: mixedSubject, actor: selfPrincipal([upper]),
    request: requestFor('replace', mixedSubject, { oldFactorUid: upper.uid, newFactor: lower }) });
  const prepared = authorizePrivilegedFactorChange(candidate);
  assert.equal(prepared.allowed, true);
  assert.deepEqual(prepared.steps,
    ['verify-and-add-new-factor', 'remove-old-factor', 'revoke-sessions', 'complete-operation']);
  assert.throws(() => authorizePrivilegedFactorChange(base({
    subject: subject({ currentEnrollments: [lower, upper] }),
    actor: selfPrincipal([lower, upper])
  })), denied);
});

test('privileged accounts can never remove their final enrolled factor', () => {
  assert.throws(() => authorizePrivilegedFactorChange(base({ action: 'remove',
    request: requestFor('remove', subject(), { newFactor: null }) })), denied);
  const twoFactors = subject({ currentEnrollments: [factor('old-factor'), factor('spare-factor')] });
  const allowed = base({ action: 'remove', subject: twoFactors,
    actor: selfPrincipal([factor('old-factor'), factor('spare-factor')]),
    request: requestFor('remove', twoFactors, { newFactor: null }) });
  assert.deepEqual(authorizePrivilegedFactorChange(allowed).steps,
    ['remove-old-factor', 'revoke-sessions', 'complete-operation']);
});

test('lost-factor and emergency recovery require two sorted distinct current Admin approvals', () => {
  for (const action of ['lost-factor-recovery', 'emergency-recovery']) {
    assert.equal(authorizePrivilegedFactorChange(emergency(action)).allowed, true);
  }
  const recoveryRequest = requestFor('lost-factor-recovery');
  const approve = (uid, overrides = {}) => approval(uid, recoveryRequest, 'lost-factor-recovery', overrides);
  const bad = [[], [approve('admin-1')], [approve('admin-2'), approve('admin-1')],
    [approve('admin-1'), approve('admin-1')], [approve('admin-1'), approve('admin-2', { approvedAt: now - 301 })],
    [approve('admin-1'), approve('admin-target')],
    [approve('admin-1'), approve('office-1', { admin: principal('office-1', 'office') })]];
  for (const approvals of bad) assert.throws(() => authorizePrivilegedFactorChange(emergency('lost-factor-recovery', { approvals })), denied);
});

test('recovery approvals bind the exact operation and subject with no self approval', () => {
  const recoveryRequest = requestFor('lost-factor-recovery');
  for (const changed of [{ operationId: 'c'.repeat(64) }, { subjectUid: 'other-target' }]) {
    assert.throws(() => authorizePrivilegedFactorChange(emergency('lost-factor-recovery', {
      request: recoveryRequest, approvals: [approval('admin-1', recoveryRequest, 'lost-factor-recovery'),
        approval('admin-2', recoveryRequest, 'lost-factor-recovery', changed)] })), denied);
  }
});

test('two-Admin approvals cannot authorize a changed action factor inventory role or idempotency key', () => {
  const original = emergency();
  const originalApprovals = original.approvals;
  const officeSubject = subject({ role: 'office', accessLevel: 'office' });
  const twoFactorSubject = subject({ currentEnrollments: [factor('old-factor'), factor('spare-factor')] });
  const candidates = [
    emergency('emergency-recovery', { approvals: originalApprovals }),
    emergency('lost-factor-recovery', { request: requestFor('lost-factor-recovery', subject(), { oldFactorUid: 'other-factor' }),
      approvals: originalApprovals }),
    emergency('lost-factor-recovery', { request: requestFor('lost-factor-recovery', subject(), { newFactor: factor('other-new') }),
      approvals: originalApprovals }),
    emergency('lost-factor-recovery', { subject: twoFactorSubject,
      request: requestFor('lost-factor-recovery', twoFactorSubject), approvals: originalApprovals }),
    emergency('lost-factor-recovery', { subject: officeSubject,
      request: requestFor('lost-factor-recovery', officeSubject), approvals: originalApprovals }),
    emergency('lost-factor-recovery', { request: requestFor('lost-factor-recovery', subject(),
      { idempotencyKey: 'PAL_FACTOR_CHANGE_OTHER' }), approvals: originalApprovals })
  ];
  for (const candidate of candidates) assert.throws(() => authorizePrivilegedFactorChange(candidate), denied);
});

test('emergency preparation denies the profile first and leaves final activation separate', () => {
  const prepared = authorizePrivilegedFactorChange(emergency('emergency-recovery'));
  assert.deepEqual(prepared.steps, ['deny-profile', 'verify-and-add-new-factor', 'remove-old-factor',
    'revoke-sessions', 'complete-denied']);
  assert.deepEqual(prepared.operation.approverUids, ['admin-1', 'admin-2']);
  assert.deepEqual(Object.keys(prepared.audit).sort(),
    ['policyVersion', 'operationId', 'requestFingerprint', 'subjectUid', 'subjectRole', 'action',
      'createdBy', 'approverUids', 'createdAt'].sort());
});

test('resume accepts only exact deterministic lock idempotency request and immutable audit', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  assert.equal(authorizePrivilegedFactorChange(resumed(prepared)).nextAttempt, 2);
  for (const changed of [
    { request: request({ idempotencyKey: 'PAL_FACTOR_CHANGE_OTHER' }) },
    { subject: subject({ accountState: 'factor-recovery-pending', profileDisabled: true, authDisabled: true,
      operationLock: { operationId: 'c'.repeat(64), version: 1 } }) },
    { audit: { ...prepared.audit, subjectUid: 'other-target' } },
    { operation: { ...prepared.operation, subjectUid: 'other-target' } }
  ]) assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared, changed)), denied);
});

test('partial replacement resumes safely before and after add without reversing order', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  assert.deepEqual(authorizePrivilegedFactorChange(resumed(prepared)).steps,
    ['verify-and-add-new-factor', 'remove-old-factor', 'revoke-sessions', 'complete-denied']);
  const afterAdd = subject({ accountState: 'factor-recovery-pending', profileDisabled: true, authDisabled: true,
    currentEnrollments: [factor('new-factor'), factor('old-factor')],
    operationLock: { operationId: prepared.operation.operationId, version: 1 } });
  assert.deepEqual(authorizePrivilegedFactorChange(resumed(prepared, { subject: afterAdd })).steps,
    ['remove-old-factor', 'revoke-sessions', 'complete-denied']);
  const afterRemove = { ...afterAdd, currentEnrollments: [factor('new-factor')] };
  assert.deepEqual(authorizePrivilegedFactorChange(resumed(prepared, { subject: afterRemove })).steps,
    ['revoke-sessions', 'complete-denied']);
});

test('resume rejects expiry exhausted attempts drift and unsupported factor state', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  for (const changed of [
    { now: prepared.operation.expiresAt + 1 },
    { operation: { ...prepared.operation, attempts: MAX_ATTEMPTS } },
    { operation: { ...prepared.operation, maxAttempts: MAX_ATTEMPTS + 1 } },
    { subject: subject({ accountState: 'factor-recovery-pending', profileDisabled: true, authDisabled: true,
      currentEnrollments: [factor('unexpected-factor')],
      operationLock: { operationId: prepared.operation.operationId, version: 1 } }) }
  ]) assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared, changed)), denied);
});

test('initial execution is attempt one four retries are allowed and a sixth total execution is denied', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  assert.equal(prepared.operation.attempts, 1);
  for (let attempts = 1; attempts < MAX_ATTEMPTS; attempts += 1) {
    const decision = authorizePrivilegedFactorChange(resumed(prepared,
      { operation: { ...prepared.operation, attempts } }));
    assert.equal(decision.nextAttempt, attempts + 1);
    assert.deepEqual(decision.attemptClaim, { operationId: prepared.operation.operationId, version: 1,
      expectedAttempts: attempts, nextAttempt: attempts + 1 });
  }
  assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared,
    { operation: { ...prepared.operation, attempts: MAX_ATTEMPTS } })), denied);
});

test('concurrent resume decisions carry one exact compare-and-set attempt claim', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  const first = authorizePrivilegedFactorChange(resumed(prepared));
  const second = authorizePrivilegedFactorChange(resumed(prepared));
  assert.deepEqual(first.attemptClaim, second.attemptClaim);
  let storedAttempts = prepared.operation.attempts;
  const claim = decision => {
    if (decision.attemptClaim.expectedAttempts !== storedAttempts) throw new Error('ATOMIC_ATTEMPT_CONFLICT');
    storedAttempts = decision.attemptClaim.nextAttempt;
  };
  claim(first);
  assert.throws(() => claim(second), /ATOMIC_ATTEMPT_CONFLICT/);
  assert.equal(storedAttempts, 2);
});

test('new operation refuses preexisting locks operation rows and audit collisions', () => {
  const prepared = authorizePrivilegedFactorChange(base());
  for (const changed of [
    { subject: subject({ operationLock: { operationId: prepared.operation.operationId, version: 1 } }) },
    { operation: prepared.operation },
    { audit: prepared.audit }
  ]) assert.throws(() => authorizePrivilegedFactorChange(base(changed)), denied);
});

test('action request shapes are exact and cannot remove before replacement is present', () => {
  for (const candidate of [
    base({ action: 'enroll' }),
    base({ action: 'remove' }),
    base({ request: request({ oldFactorUid: 'new-factor' }) }),
    base({ request: request({ oldFactorUid: '' }) })
  ]) assert.throws(() => authorizePrivilegedFactorChange(candidate), denied);
  const prepared = authorizePrivilegedFactorChange(emergency());
  const removedBeforeAdd = subject({ accountState: 'factor-recovery-pending', profileDisabled: true,
    authDisabled: true, currentEnrollments: [factor('spare-factor')],
    operationLock: { operationId: prepared.operation.operationId, version: 1 } });
  assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared, { subject: removedBeforeAdd })), denied);
});

test('pending operation schema binds TTL attempts revocation version and result exactly', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  const changes = [
    { expiresAt: prepared.operation.expiresAt + 1 }, { attempts: -1 }, { maxAttempts: 6 },
    { revokeRequired: false }, { version: 0 }, { result: { status: 'pending' } },
    { beforeFactors: [factor('old-factor'), factor('old-factor')] }, { unknown: true }
  ];
  for (const change of changes) assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared,
    { operation: { ...prepared.operation, ...change } })), denied);
});

test('every emergency resume requires two still-current fresh MFA Admin approvals', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  const requestValue = { operationId: prepared.operation.operationId, idempotencyKey: prepared.operation.idempotencyKey,
    oldFactorUid: prepared.operation.oldFactorUid, newFactor: prepared.operation.newFactor };
  const approve = (uid, overrides = {}) => approval(uid, requestValue, prepared.operation.action, overrides);
  const invalidApprovals = [
    [approve('admin-1'), approve('admin-2', { admin: principal('admin-2', 'admin', { authDisabled: true }) })],
    [approve('admin-1'), approve('admin-2', { admin: principal('admin-2', 'admin', { sessionRevoked: true }) })],
    [approve('admin-1'), approve('admin-2', { admin: principal('admin-2', 'admin', { currentEnrollments: [factor('other')] }) })]
  ];
  for (const approvals of invalidApprovals) {
    assert.throws(() => authorizePrivilegedFactorChange(resumed(prepared, { approvals })), denied);
  }
  const profileDeniedOnly = subject({ accountState: 'factor-recovery-pending', profileDisabled: true,
    authDisabled: false, operationLock: { operationId: prepared.operation.operationId, version: 1 } });
  assert.equal(authorizePrivilegedFactorChange(resumed(prepared, { subject: profileDeniedOnly })).allowed, true);
});

test('ordinary completed replay stays active and exact while emergency completion remains denied', () => {
  const prepared = authorizePrivilegedFactorChange(base());
  const completedAt = now + 30;
  const operation = { ...prepared.operation, status: 'complete', result: { status: 'complete',
    finalFactors: [factor('new-factor')], revoked: true, completedAt, attempt: prepared.operation.attempts } };
  const replay = resumed(prepared, { now: completedAt, operation,
    actor: selfPrincipal([factor('new-factor')]),
    subject: subject({ currentEnrollments: [factor('new-factor')], operationLock: null }) });
  assert.deepEqual(authorizePrivilegedFactorChange(replay).steps, []);
  assert.throws(() => authorizePrivilegedFactorChange({ ...replay,
    subject: subject({ accountState: 'factor-recovery-complete', profileDisabled: true, authDisabled: true,
      currentEnrollments: [factor('new-factor')], operationLock: null }) }), denied);
});

test('completed replay requires exact bounded result final factors and zero steps', () => {
  const prepared = authorizePrivilegedFactorChange(emergency());
  const completedAt = now + 60;
  const operation = { ...prepared.operation, status: 'complete', result: { status: 'complete',
    finalFactors: [factor('new-factor')], revoked: true, completedAt, attempt: prepared.operation.attempts } };
  const completed = resumed(prepared, { now: completedAt, operation,
    subject: subject({ accountState: 'factor-recovery-complete', profileDisabled: true, authDisabled: true,
      currentEnrollments: [factor('new-factor')], operationLock: null }) });
  const result = authorizePrivilegedFactorChange(completed);
  assert.equal(result.duplicate, true);
  assert.deepEqual(result.steps, []);
  for (const corrupt of [{ ...operation.result, revoked: false }, { ...operation.result, secret: 'factor-secret' },
    { ...operation.result, finalFactors: [factor('old-factor')] }, { ...operation.result, attempt: 2 }]) {
    assert.throws(() => authorizePrivilegedFactorChange({ ...completed, operation: { ...operation, result: corrupt } }), denied);
  }
});

test('schemas reject unknown fields unsorted factors unsupported factors and standing bypasses', () => {
  for (const candidate of [
    base({ bypass: true }),
    base({ subject: subject({ bootstrapEmail: 'owner@example.invalid' }) }),
    base({ subject: subject({ currentEnrollments: [factor('z-factor'), factor('a-factor')] }), request: request() }),
    base({ request: { ...request(), newFactor: factor('new-factor', 'webauthn') } })
  ]) assert.throws(() => authorizePrivilegedFactorChange(candidate), denied);
});

test('all denials are bounded and suppress identifiers factor data and backend detail', () => {
  const secret = 'phone=+15555550123 factor=factor-secret backend=internal';
  assert.throws(() => authorizePrivilegedFactorChange(base({ request: request({ oldFactorUid: secret }) })), error => {
    denied(error);
    assert.doesNotMatch(error.message, /phone|factor-secret|backend|internal|1555/);
    return true;
  });
});

test('pure policy performs no I/O Auth mutation token operation or bootstrap lookup', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-recovery-policy.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /firebase|firestore|\.collection\(|\.doc\(|\.get\(|\.where\(|\.list\(|updateUser|revokeRefreshTokens|bootstrapEmail/i);
  assert.equal((source.match(/require\(/g) || []).length, 1);
  assert.match(source, /require\('node:crypto'\)/);
});
