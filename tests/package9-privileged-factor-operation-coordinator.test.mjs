import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorOperationCoordinator } = require('../functions/privileged-factor-operation-coordinator.js');
const operationId = 'd'.repeat(64);
const factor = (uid, factorId = 'totp') => ({ uid, factorId });
const oldFactor = factor('old-factor');
const newFactor = factor('new-factor');
const before = [oldFactor];
const afterAdd = [newFactor, oldFactor];
const final = [newFactor];
const attemptClaim = (version = 1, expectedAttempts = 0) =>
  ({ operationId, version, expectedAttempts, nextAttempt: expectedAttempts + 1 });
const stageClaim = (expectedStage, nextStage, version = 1) =>
  ({ operationId, version, expectedStage, nextStage });
const context = (overrides = {}) => ({
  kind: 'ordinary', status: 'pending', action: 'replace', subjectUid: 'admin-target',
  operationId, requestFingerprint: operationId, attemptClaim: attemptClaim(),
  stage: 'awaiting-add', stageClaim: stageClaim('awaiting-add', 'after-add-confirmed'),
  beforeFactors: before, afterAddFactors: afterAdd, finalFactors: final, ...overrides
});
const receipt = stage => ({ operationId, requestFingerprint: operationId, subjectUid: 'admin-target', stage,
  issuedAt: 1000, expiresAt: 1100, nonce: `abcdefghijklmnopqrstuv-${stage}` });
const denied = error => {
  assert.equal(error.code, 'permission-denied');
  assert.equal(error.message, 'Privileged factor operation denied.');
  return true;
};
function harness({ prepared = context(), inventories = [afterAdd], claim = true, stageCas = true,
  verify = true, completionMode = 'true', failStage = '' } = {}) {
  const events = [];
  let inventoryIndex = 0;
  const adapter = {
    prepare: async () => { events.push('prepare'); return prepared; },
    claimAttempt: async (_context, value) => {
      events.push(`claim:${value.expectedAttempts}->${value.nextAttempt}`); return claim;
    },
    confirmStage: async (_context, value, receiptStage) => {
      events.push(`stageCAS:${value.expectedStage}->${value.nextStage}:${receiptStage}`);
      if (failStage === receiptStage) throw new Error('private');
      return stageCas;
    },
    complete: async () => {
      events.push('complete');
      if (failStage === 'complete') throw new Error('private');
      return { true: true, false: false, undefined: undefined, null: null,
        object: {}, string: 'true' }[completionMode];
    }
  };
  const authApi = {
    getUser: async () => {
      events.push('getUser');
      const values = inventories[Math.min(inventoryIndex++, inventories.length - 1)];
      return { multiFactor: { enrolledFactors: values } };
    },
    revokeRefreshTokens: async () => { events.push('revoke'); if (failStage === 'revoke') throw new Error('private'); }
  };
  const receiptVerifier = {
    verify: async (_value, expected) => { events.push(`verify:${expected.stage}`); return verify; }
  };
  return { coordinator: createPrivilegedFactorOperationCoordinator({ adapter, authApi, receiptVerifier,
    now: () => 1050 }), events };
}

test('replacement uses separate add and remove invocations with persisted stage CAS', async () => {
  const add = harness();
  assert.deepEqual(await add.coordinator.execute({ request: {}, receipts: [receipt('after-add')] }),
    { status: 'REMOVE_OLD_FACTOR_REQUIRED', duplicate: false });
  assert.deepEqual(add.events, ['prepare', 'claim:0->1', 'verify:after-add', 'getUser',
    'stageCAS:awaiting-add->after-add-confirmed:after-add']);

  const remove = harness({ prepared: context({ stage: 'after-add-confirmed',
    stageClaim: stageClaim('after-add-confirmed', 'after-remove-confirmed', 2),
    attemptClaim: attemptClaim(2, 1) }), inventories: [final, final] });
  assert.deepEqual(await remove.coordinator.execute({ request: {}, receipts: [receipt('after-remove')] }),
    { status: 'complete', duplicate: false });
  assert.deepEqual(remove.events, ['prepare', 'claim:1->2', 'verify:after-remove', 'getUser',
    'stageCAS:after-add-confirmed->after-remove-confirmed:after-remove', 'revoke', 'getUser', 'complete']);
});

test('fake Auth inventory cannot change between replacement stages in one invocation', async () => {
  const { coordinator, events } = harness({ inventories: [afterAdd, final] });
  await assert.rejects(coordinator.execute({ request: {},
    receipts: [receipt('after-add'), receipt('after-remove')] }), denied);
  assert.deepEqual(events, ['prepare']);
});

test('client receipt cannot substitute for fresh exact server inventory', async () => {
  const { coordinator, events } = harness({ inventories: [before] });
  await assert.rejects(coordinator.execute({ request: {}, receipts: [receipt('after-add')] }), denied);
  assert.deepEqual(events, ['prepare', 'claim:0->1', 'verify:after-add', 'getUser']);
});

test('attempt or stage CAS loss stops before revocation and completion', async () => {
  const attempt = harness({ claim: false });
  await assert.rejects(attempt.coordinator.execute({ request: {}, receipts: [receipt('after-add')] }), denied);
  assert.deepEqual(attempt.events, ['prepare', 'claim:0->1']);

  const stage = harness({ stageCas: false });
  await assert.rejects(stage.coordinator.execute({ request: {}, receipts: [receipt('after-add')] }), denied);
  assert.deepEqual(stage.events, ['prepare', 'claim:0->1', 'verify:after-add', 'getUser',
    'stageCAS:awaiting-add->after-add-confirmed:after-add']);
});

test('final-confirmed retry recovers revocation or completion failure', async () => {
  const prepared = context({ stage: 'after-remove-confirmed', stageClaim: null,
    attemptClaim: attemptClaim(3, 2) });
  for (const failStage of ['revoke', 'complete']) {
    const failed = harness({ prepared, inventories: [final, final], failStage });
    await assert.rejects(failed.coordinator.execute({ request: {}, receipts: [] }), denied);
    assert.equal(failed.events.includes('complete'), failStage === 'complete');
    assert.equal(failed.events.some(value => value.startsWith('stageCAS:')), false);

    const retry = harness({ prepared: context({ ...prepared, attemptClaim: attemptClaim(4, 3) }),
      inventories: [final, final] });
    assert.deepEqual(await retry.coordinator.execute({ request: {}, receipts: [] }),
      { status: 'complete', duplicate: false });
    assert.deepEqual(retry.events, ['prepare', 'claim:3->4', 'getUser', 'revoke', 'getUser', 'complete']);
  }
});

test('completion requires an exact positive CAS acknowledgement', async () => {
  const prepared = context({ stage: 'after-remove-confirmed', stageClaim: null });
  for (const completionMode of ['false', 'undefined', 'null', 'object', 'string']) {
    const candidate = harness({ prepared, inventories: [final, final], completionMode });
    await assert.rejects(candidate.coordinator.execute({ request: {}, receipts: [] }), denied);
    assert.deepEqual(candidate.events, ['prepare', 'claim:0->1', 'getUser', 'revoke', 'getUser', 'complete']);
  }
  const thrown = harness({ prepared, inventories: [final, final], failStage: 'complete' });
  await assert.rejects(thrown.coordinator.execute({ request: {}, receipts: [] }), denied);
  assert.equal(thrown.events.at(-1), 'complete');
});

test('enroll and remove use exact single transitions and confirmed retry', async () => {
  const enroll = harness({ prepared: context({ action: 'enroll', stage: 'awaiting-add',
    stageClaim: stageClaim('awaiting-add', 'after-add-confirmed'), finalFactors: afterAdd }),
  inventories: [afterAdd, afterAdd] });
  await enroll.coordinator.execute({ request: {}, receipts: [receipt('after-add')] });
  assert.ok(enroll.events.indexOf('stageCAS:awaiting-add->after-add-confirmed:after-add') < enroll.events.indexOf('revoke'));

  const remove = harness({ prepared: context({ action: 'remove', stage: 'awaiting-remove',
    stageClaim: stageClaim('awaiting-remove', 'after-remove-confirmed'), beforeFactors: afterAdd,
    afterAddFactors: null }), inventories: [final, final] });
  await remove.coordinator.execute({ request: {}, receipts: [receipt('after-remove')] });
  assert.ok(remove.events.indexOf('stageCAS:awaiting-remove->after-remove-confirmed:after-remove') < remove.events.indexOf('revoke'));

  const enrollRetry = harness({ prepared: context({ action: 'enroll', stage: 'after-add-confirmed',
    stageClaim: null, finalFactors: afterAdd }), inventories: [afterAdd, afterAdd] });
  await enrollRetry.coordinator.execute({ request: {}, receipts: [] });
  assert.equal(enrollRetry.events.some(value => value.startsWith('stageCAS:')), false);
});

test('recovery and completed replay return fixed states with no external work', async () => {
  const recovery = harness({ prepared: context({ kind: 'recovery', action: 'lost-factor-recovery',
    stage: 'mechanism-required', stageClaim: null }) });
  assert.deepEqual(await recovery.coordinator.execute({ secret: 'ignored' }),
    { status: 'RECOVERY_MECHANISM_REQUIRED', duplicate: false });
  assert.deepEqual(recovery.events, ['prepare']);

  const complete = harness({ prepared: context({ status: 'complete', stage: 'complete',
    attemptClaim: null, stageClaim: null }) });
  assert.deepEqual(await complete.coordinator.execute({ secret: 'ignored' }),
    { status: 'complete', duplicate: true });
  assert.deepEqual(complete.events, ['prepare']);
});

test('kind action and action stage mismatches fail closed', async () => {
  for (const prepared of [
    context({ kind: 'recovery', action: 'replace', stage: 'mechanism-required', stageClaim: null }),
    context({ kind: 'ordinary', action: 'emergency-recovery' }),
    context({ action: 'replace', stage: 'after-add-confirmed', stageClaim: null }),
    context({ action: 'replace', stageClaim: stageClaim('awaiting-add', 'after-remove-confirmed') })
  ]) {
    const candidate = harness({ prepared });
    await assert.rejects(candidate.coordinator.execute({ request: {}, receipts: [] }), denied);
    assert.deepEqual(candidate.events, ['prepare']);
  }
});

test('factor arrays must be strictly sorted and unique in every context', async () => {
  for (const prepared of [
    context({ afterAddFactors: [oldFactor, newFactor] }),
    context({ afterAddFactors: [newFactor, newFactor] }),
    context({ finalFactors: [newFactor, newFactor] })
  ]) await assert.rejects(harness({ prepared }).coordinator.execute({ request: {}, receipts: [] }), denied);
});

test('mixed-case factor IDs use locale-independent code-unit ordering', async () => {
  const upper = factor('B-factor');
  const lower = factor('a-factor');
  const prepared = context({ action: 'enroll', stage: 'awaiting-add',
    stageClaim: stageClaim('awaiting-add', 'after-add-confirmed'),
    beforeFactors: [upper], afterAddFactors: [upper, lower], finalFactors: [upper, lower] });
  const candidate = harness({ prepared, inventories: [[lower, upper], [upper, lower]] });
  assert.deepEqual(await candidate.coordinator.execute({ request: {}, receipts: [receipt('after-add')] }),
    { status: 'complete', duplicate: false });
});

test('receipt binding expiry verifier and cardinality fail closed', async () => {
  for (const receipts of [
    [],
    [receipt('after-add'), receipt('after-remove')],
    [{ ...receipt('after-add'), operationId: 'e'.repeat(64) }],
    [{ ...receipt('after-add'), expiresAt: 1049 }]
  ]) await assert.rejects(harness().coordinator.execute({ request: {}, receipts }), denied);
  await assert.rejects(harness({ verify: false }).coordinator.execute(
    { request: {}, receipts: [receipt('after-add')] }), denied);
});

test('coordinator exposes no server factor mutation enrollment or secret persistence surface', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-operation-coordinator.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /updateUser|enrollFactor|multiFactor\s*:|phoneNumber|totpSecret|firestore|\.collection\(|\.doc\(/i);
  assert.match(source, /authApi\.getUser/);
  assert.match(source, /authApi\.revokeRefreshTokens/);
});
