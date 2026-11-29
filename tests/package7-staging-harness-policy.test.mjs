import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const policy = require('../tools/package7-staging-harness-policy.js');

const prefix = 'PAL-SYNTHETIC-P7-STAGING-abcdef123456';
const email = `${prefix.toLowerCase()}-admin@example.invalid`;
const candidate = { localId: 'synthetic-uid', email, createdAt: '10000' };

test('network-after-create Auth ambiguity adopts only exact newly created identity', () => {
  assert.equal(policy.authAdoptionDecision({ transportError: true, preflightAbsent: true, candidate, email, prefix,
    startedAt: 9000, now: 11000 }), 'synthetic-uid');
  assert.throws(() => policy.authAdoptionDecision({ transportError: true, preflightAbsent: true,
    candidate: { ...candidate, email: 'other@example.invalid' }, email, prefix, startedAt: 9000, now: 11000 }), /not owned/);
});

test('explicit Auth collision is never adopted or deletion-authorized', () => {
  assert.throws(() => policy.authAdoptionDecision({ status: 400, errorCode: 'EMAIL_EXISTS', preflightAbsent: true,
    candidate, email, prefix, startedAt: 9000, now: 11000 }), /collision/);
});

test('Auth deletion requires exact UID email namespace and creation window', () => {
  const expected = { uid: 'synthetic-uid', email, prefix, startedAt: 9000, createdByDeadline: 11000 };
  assert.equal(policy.requireAuthCleanupOwnership({ candidate, expected }), true);
  assert.throws(() => policy.requireAuthCleanupOwnership({ candidate: { ...candidate, localId: 'other' }, expected }), /ownership/);
});

test('seeded operation ambiguity requires exact synthetic marker and known actors', () => {
  const document = { syntheticRunId: prefix, reason: `${prefix} recovery`, actorUid: 'admin', targetUid: 'target' };
  assert.equal(policy.documentAdoptionDecision({ transportError: true, path: 'accountAdminOperations/op', document,
    prefix, knownUids: ['admin', 'target'] }), true);
  assert.throws(() => policy.documentAdoptionDecision({ transportError: true, path: 'accountAdminOperations/op',
    document: { ...document, syntheticRunId: 'wrong' }, prefix, knownUids: ['admin', 'target'] }), /not owned/);
});

test('refresh polling rejects rotated tokens as inconclusive', () => {
  assert.equal(policy.refreshDecision({ status: 400, originalToken: 'old' }), 'revoked');
  assert.equal(policy.refreshDecision({ status: 200, originalToken: 'same', returnedToken: 'same' }), 'retry');
  assert.throws(() => policy.refreshDecision({ status: 200, originalToken: 'old', returnedToken: 'new' }), /inconclusive/);
});

test('ambiguous Firestore target survives unavailable lookup and is adopted during later cleanup', async () => {
  let registered = true;
  assert.equal(await policy.resolveAmbiguousDocumentTarget({ lookup: async () => { throw new Error('unavailable'); },
    adoption: () => true, removeTarget: () => { registered = false; } }), 'retain');
  assert.equal(registered, true);
  assert.equal(await policy.resolveAmbiguousDocumentTarget({ lookup: async () => ({ syntheticRunId: prefix }),
    adoption: candidate => assert.equal(candidate.syntheticRunId, prefix), removeTarget: () => { registered = false; } }), 'adopted');
  assert.equal(registered, true);
});

test('ambiguous targets clear only on exact absence or explicit unowned conflict', async () => {
  let documentRegistered = true;
  assert.equal(await policy.resolveAmbiguousDocumentTarget({ lookup: async () => null, adoption: () => true,
    removeTarget: () => { documentRegistered = false; } }), 'absent');
  assert.equal(documentRegistered, false);
  let authRegistered = true;
  await assert.rejects(policy.resolveAmbiguousAuthTarget({ lookup: async () => ({ localId: 'other' }),
    adoption: () => { throw new Error('unowned'); }, removeTarget: () => { authRegistered = false; }, setUid: () => {} }), /unowned/);
  assert.equal(authRegistered, false);
});

test('explicit create conflicts remove an attempted target without adopting or deleting it', () => {
  let documentRegistered = true;
  assert.equal(policy.removeExplicitCreateConflict({ kind: 'document', status: 409,
    removeTarget: () => { documentRegistered = false; } }), true);
  assert.equal(documentRegistered, false);
  let authRegistered = true;
  assert.equal(policy.removeExplicitCreateConflict({ kind: 'auth', errorCode: 'EMAIL_EXISTS',
    removeTarget: () => { authRegistered = false; } }), true);
  assert.equal(authRegistered, false);
});

test('ambiguous Auth target survives unavailable lookup and later cleanup adopts exact identity', async () => {
  const entry = { uid: '', email };
  let registered = true;
  assert.equal(await policy.resolveAmbiguousAuthTarget({ lookup: async () => { throw new Error('unavailable'); },
    adoption: () => 'synthetic-uid', removeTarget: () => { registered = false; }, setUid: uid => { entry.uid = uid; } }), 'retain');
  assert.equal(registered, true);
  const found = await policy.resolveAuthCleanupCandidate({ entry, lookupByUid: async () => null,
    lookupByEmail: async () => candidate, ownership: (value, expected) => {
      assert.equal(value.email, expected.email); return true;
    } });
  assert.equal(found.localId, 'synthetic-uid');
  assert.equal(entry.uid, 'synthetic-uid');
});

test('two-pass cleanup removes late-created owned Firestore and Auth targets', async () => {
  const state = { pass: 0, document: false, auth: false, deletedDocument: false, deletedAuth: false };
  const failures = await policy.runTwoPassCleanup({ delayMs: 45000,
    wait: async delay => { assert.equal(delay, 45000); state.pass += 1; state.document = true; state.auth = true; },
    sweep: async () => {
      if (state.pass === 0) return [];
      if (state.document) { state.deletedDocument = true; state.document = false; }
      if (state.auth) { state.deletedAuth = true; state.auth = false; }
      return [];
    } });
  assert.deepEqual(failures, []);
  assert.equal(state.deletedDocument, true);
  assert.equal(state.deletedAuth, true);
});

test('two-pass cleanup ignores first transient failure but refuses late unowned target', async () => {
  let pass = 0;
  const failures = await policy.runTwoPassCleanup({ wait: async () => { pass += 1; },
    sweep: async () => pass === 0 ? [{ fatal: false, message: 'unavailable' }]
      : [{ fatal: true, message: 'ownership mismatch' }] });
  assert.deepEqual(failures, [{ fatal: true, message: 'ownership mismatch' }]);
});

test('baseline-preserving mode requires exactly nine users before and after', () => {
  assert.equal(policy.requireExactBaselineCount(9, 9), 9);
  for (const count of [0, 8, 10, -1, NaN]) assert.throws(() => policy.requireExactBaselineCount(count, 9), /baseline mismatch/);
});

test('callable failure metadata accepts only fixed names stages and correlation IDs', () => {
  const correlationId = '123e4567-e89b-42d3-a456-426614174000';
  assert.deepEqual(policy.boundedCallableFailure({ name: 'assignUserRoleV1', http: 503, status: 'UNAVAILABLE',
    details: { stage: 'finish', correlationId, uid: 'must-not-copy', email: 'must-not-copy@example.invalid' } }),
  { callable: 'assignUserRoleV1', http: 503, status: 'UNAVAILABLE', stage: 'finish', substage: 'unreported', correlationId });
  assert.deepEqual(policy.boundedCallableFailure({ name: 'other', http: 'bad', status: 'bad status',
    details: { stage: 'payload', correlationId: 'bad', token: 'secret' } }),
  { callable: 'unreported', http: 0, status: 'APPLICATION_ERROR', stage: 'unreported', substage: 'unreported', correlationId: 'unreported' });
});

test('callable failure metadata accepts prepare substages only during prepare', () => {
  const correlationId = '123e4567-e89b-42d3-a456-426614174000';
  for (const substage of ['prepare-existing-operation', 'prepare-target-auth', 'prepare-transaction-read',
    'prepare-policy', 'prepare-commit']) {
    assert.equal(policy.boundedCallableFailure({ name: 'assignUserRoleV1', http: 503, status: 'UNAVAILABLE',
      details: { stage: 'prepare', substage, correlationId } }).substage, substage);
  }
  for (const details of [
    { stage: 'prepare', substage: 'arbitrary', correlationId },
    { stage: 'finish', substage: 'prepare-commit', correlationId },
    { stage: 'prepare', substage: { value: 'prepare-policy' }, correlationId }
  ]) assert.equal(policy.boundedCallableFailure({ name: 'assignUserRoleV1', http: 503, status: 'UNAVAILABLE', details }).substage, 'unreported');
});
