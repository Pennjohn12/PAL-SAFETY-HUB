import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { creatorProvenanceForTransition } = require('../functions-employee-link/two-person-approval-policy.js');

const current = (overrides = {}) => ({ authUid: 'target-1', creatorUid: 'office-1',
  state: 'pending-office-approval', ...overrides });
const input = (overrides = {}) => ({ action: 'approve', actorUid: 'admin-2', targetUid: 'target-1',
  current: current(), ...overrides });

test('create derives immutable creator provenance only from authenticated actor UID', () => {
  assert.deepEqual(creatorProvenanceForTransition({ action: 'create-pending', actorUid: 'office-1',
    targetUid: 'target-1', current: null }), { creatorUid: 'office-1', approvingUid: null });
});

test('approval requires a distinct approving Admin UID and exact pending provenance', () => {
  assert.deepEqual(creatorProvenanceForTransition(input()), { creatorUid: 'office-1', approvingUid: 'admin-2' });
  assert.throws(() => creatorProvenanceForTransition(input({ actorUid: 'office-1' })), /TWO_PERSON/);
  assert.throws(() => creatorProvenanceForTransition(input({ actorUid: 'target-1' })), /TWO_PERSON/);
});

test('legacy pending links without creator provenance fail closed', () => {
  const legacy = { authUid: 'target-1', state: 'pending-office-approval' };
  assert.throws(() => creatorProvenanceForTransition(input({ current: legacy })), /PROVENANCE/);
});

test('creator provenance is carried unchanged through approve revoke and relink', () => {
  const cases = [['approve', 'pending-office-approval'], ['revoke', 'active'], ['relink', 'revoked']];
  for (const [action, state] of cases) {
    const result = creatorProvenanceForTransition(input({ action, current: current({ state }) }));
    assert.equal(result.creatorUid, 'office-1');
    assert.equal(result.approvingUid, action === 'approve' ? 'admin-2' : null);
  }
});

test('action state target and creator-target bindings are exact', () => {
  for (const bad of [input({ action: 'unknown' }), input({ current: current({ state: 'active' }) }),
    input({ current: current({ authUid: 'other-target' }) }),
    input({ current: current({ creatorUid: 'target-1' }) })]) {
    assert.throws(() => creatorProvenanceForTransition(bad), /PROVENANCE/);
  }
});

test('creator provenance schema rejects additions removals and malformed UIDs', () => {
  for (const bad of [input({ browserCreatorUid: 'admin-2' }), input({ current: { ...current(), extra: true } }),
    input({ current: { authUid: 'target-1', state: 'pending-office-approval' } }),
    input({ actorUid: 'admin/2' }), input({ targetUid: '..' }),
    input({ current: current({ creatorUid: 'office\n1' }) })]) {
    assert.throws(() => creatorProvenanceForTransition(bad), /PROVENANCE/);
  }
});

test('create rejects preexisting state and self-target provenance', () => {
  assert.throws(() => creatorProvenanceForTransition({ action: 'create-pending', actorUid: 'office-1',
    targetUid: 'target-1', current: current() }), /PROVENANCE/);
  assert.throws(() => creatorProvenanceForTransition({ action: 'create-pending', actorUid: 'target-1',
    targetUid: 'target-1', current: null }), /TWO_PERSON/);
});

test('denials are bounded and never reflect supplied identifiers', () => {
  assert.throws(() => creatorProvenanceForTransition(input({ actorUid: 'secret/value' })), error => {
    assert.equal(error.code, 'permission-denied');
    assert.doesNotMatch(error.message, /secret|value|admin|office|target/);
    return true;
  });
});
