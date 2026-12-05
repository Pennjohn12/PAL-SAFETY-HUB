import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { RECOVERY_CODE_PROVIDER, createPrivilegedFactorRecoveryMechanism } =
  require('../functions/privileged-factor-recovery-mechanism');
const operationId = 'e'.repeat(64);
const context = (overrides = {}) => ({ kind: 'recovery', status: 'pending', action: 'lost-factor-recovery',
  operationId, requestFingerprint: operationId, subjectUid: 'admin-target', subjectRole: 'admin',
  stage: 'mechanism-required', version: 1, idempotencyKey: 'RECOVERY_REQUEST_1234567890',
  createdAt: 900, expiresAt: 1900, approverUids: ['admin-1', 'admin-2'],
  beforeFactors: [{ uid: 'old-factor', factorId: 'totp' }],
  lock: { operationId, version: 1 }, proofClaim: { operationId, version: 1,
    expectedState: 'available', nextState: 'consumed', claimedProofId: null, consumedAt: null },
  claimedProof: null, executionLeaseId:null,executionStage:null, ...overrides });
const proof = (overrides = {}) => ({ proofId: 'RECOVERY_PROOF_1234567890', kind: 'recovery-code',
  operationId, requestFingerprint: operationId, subjectUid: 'admin-target', verifiedAt: 990,
  expiresAt: 1100, verifierUid: RECOVERY_CODE_PROVIDER, ...overrides });
const denied = error => error?.code === 'permission-denied'
  && error?.message === 'Privileged factor recovery mechanism denied.';

function harness({ prepared = context(), verified = proof(), current = 1000,
  claim = true, confirm = true,
  preUser = { uid: 'admin-target', disabled: false, emailVerified: true,
    multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
  postUser = { uid: 'admin-target', disabled: false,
    emailVerified: true,
    multiFactor: { enrolledFactors: [] } }, fail = '' } = {}) {
  const events = [];
  let reads = 0;
  const adapter = {
    prepare: async () => { events.push('prepare'); if (fail === 'prepare') throw new Error('private'); return prepared; },
    claimProof: async (_context, claimValue, audit) => { events.push(['claim', claimValue, audit]); return claim; },
    acquireExecutionLease:async()=>{events.push('lease');return 'AQEBAQEBAQEBAQEBAQEBAQ';},
    validateExecutionLease:async()=>{events.push('validate-lease');return true;},
    advanceExecutionStage:async(_context,_leaseId,from,to)=>{events.push(['advance',from,to]);return true;},
    confirmFactorReset: async (_context, audit,leaseId) => { events.push(['confirm', audit,leaseId]); return confirm; }
  };
  const proofVerifier = { verify: async (_value, expected) => {
    events.push(['verify', expected]); if (fail === 'verify') throw new Error('private'); return verified;
  } };
  const authApi = {
    updateUser: async (uid, update) => { events.push(['clear', uid, update]); if (fail === 'clear') throw new Error('private'); },
    revokeRefreshTokens: async uid => { events.push(['revoke', uid]); if (fail === 'revoke') throw new Error('private'); },
    getUser: async uid => { events.push(['read', uid]); if (fail === 'read') throw new Error('private');
      return reads++ === 0 ? preUser : postUser; }
  };
  return { mechanism: createPrivilegedFactorRecoveryMechanism({ adapter, proofVerifier, authApi, now: () => current }), events };
}

test('lost-factor recovery consumes one bound code then clears factors revokes and remains denied', async () => {
  const candidate = harness();
  assert.deepEqual(await candidate.mechanism.execute({ request: {}, proof: { opaque: true } }),
    { status: 'ENROLL_NEW_FACTOR_REQUIRED', duplicate: false });
  assert.deepEqual(candidate.events.map(value => Array.isArray(value) ? value[0] : value),
    ['prepare','verify','claim','lease','validate-lease','read','validate-lease','advance','validate-lease',
      'revoke','validate-lease','advance','validate-lease','validate-lease','clear','validate-lease','advance',
      'validate-lease','revoke','validate-lease','advance','validate-lease','read','validate-lease','confirm']);
  assert.deepEqual(candidate.events.find(value=>Array.isArray(value)&&value[0]==='clear'),
    ['clear','admin-target',{multiFactor:null}]);
  const audit = candidate.events[2][2];
  assert.deepEqual(Object.keys(audit).sort(), ['action','approverUids','idempotencyKey','operationId','proofExpiresAt','proofId',
    'proofKind','requestFingerprint','schemaVersion','subjectUid','verifiedAt','verifierUid'].sort());
});

test('emergency recovery requires a third human distinct from subject and both approvers', async () => {
  const prepared = context({ action: 'emergency-recovery' });
  const valid = proof({ kind: 'offline-identity', verifierUid: 'office-verifier' });
  assert.equal((await harness({ prepared, verified: valid }).mechanism.execute({ request: {}, proof: {} })).status,
    'ENROLL_NEW_FACTOR_REQUIRED');
  for (const verifierUid of ['admin-target', 'admin-1', 'admin-2', RECOVERY_CODE_PROVIDER]) {
    await assert.rejects(harness({ prepared, verified: { ...valid, verifierUid } }).mechanism
      .execute({ request: {}, proof: {} }), denied);
  }
});

test('exact consumed replay uses persisted proof evidence without reusing client proof or verifier', async () => {
  const prepared = context({ stage: 'proof-consumed', executionStage:'claimed', proofClaim: { operationId, version: 1,
    expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'RECOVERY_PROOF_1234567890',
    consumedAt: 1000 }, claimedProof: proof() });
  const candidate = harness({ prepared, current: 1150 });
  assert.deepEqual(await candidate.mechanism.execute({ request: {}, proof: null }),
    { status: 'ENROLL_NEW_FACTOR_REQUIRED', duplicate: true });
  assert.deepEqual(candidate.events.map(value => Array.isArray(value) ? value[0] : value),
    ['prepare','claim','lease','validate-lease','read','validate-lease','advance','validate-lease','revoke',
      'validate-lease','advance','validate-lease','validate-lease','clear','validate-lease','advance',
      'validate-lease','revoke','validate-lease','advance','validate-lease','read','validate-lease','confirm']);
  const substituted = harness({ prepared });
  await assert.rejects(substituted.mechanism.execute({ request: {}, proof: { substituted: true } }), denied);
  assert.deepEqual(substituted.events, ['prepare']);
});

test('a failure after first claim retries from persisted consumed evidence without an available proof', async () => {
  const first = harness({ fail: 'clear' });
  await assert.rejects(first.mechanism.execute({ request: {}, proof: { opaque: true } }), denied);
  assert.deepEqual(first.events.map(value => Array.isArray(value) ? value[0] : value),
    ['prepare','verify','claim','lease','validate-lease','read','validate-lease','advance','validate-lease',
      'revoke','validate-lease','advance','validate-lease','validate-lease','clear']);
  const prepared = context({ stage: 'proof-consumed', executionStage:'clear', proofClaim: { operationId, version: 1,
    expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'RECOVERY_PROOF_1234567890',
    consumedAt: 1000 }, claimedProof: proof() });
  const retry = harness({ prepared });
  assert.equal((await retry.mechanism.execute({ request: {}, proof: null })).duplicate, true);
  assert.equal(retry.events.some(value => Array.isArray(value) && value[0] === 'verify'), false);
});

test('pre-clear identity and inventory drift deny before destructive mutation', async () => {
  const invalid = [
    { uid: 'other', disabled: false, emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
    { uid: 'admin-target', disabled: true, emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
    { uid: 'admin-target', disabled: null, emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
    { uid: 'admin-target', emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
    { uid: 'admin-target', disabled: false, emailVerified: false,
      multiFactor: { enrolledFactors: [{ uid: 'old-factor', factorId: 'totp' }] } },
    { uid: 'admin-target', disabled: false, emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'changed-factor', factorId: 'phone' }] } },
    { uid: 'admin-target', disabled: false, emailVerified: true, multiFactor: { enrolledFactors: [] } }
  ];
  for (const preUser of invalid) {
    const candidate = harness({ preUser });
    await assert.rejects(candidate.mechanism.execute({ request: {}, proof: {} }), denied);
    assert.equal(candidate.events.some(value => Array.isArray(value) && value[0] === 'clear'), false);
  }
});

test('consumed replay accepts exact stored-before or zero inventory and skips an already-complete clear', async () => {
  const prepared = context({ stage: 'proof-consumed', executionStage:'clear', proofClaim: { operationId, version: 1,
    expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'RECOVERY_PROOF_1234567890',
    consumedAt: 1000 }, claimedProof: proof() });
  const empty = { uid: 'admin-target', disabled: false, emailVerified: true,
    multiFactor: { enrolledFactors: [] } };
  const candidate = harness({ prepared, preUser: empty });
  assert.equal((await candidate.mechanism.execute({ request: {}, proof: null })).duplicate, true);
  assert.equal(candidate.events.some(value => Array.isArray(value) && value[0] === 'clear'), false);
});

test('consumed replay accepts exact consumption time and rejects a future server consumption time', async () => {
  const prepared = context({ stage: 'proof-consumed', executionStage:'claimed', proofClaim: { operationId, version: 1,
    expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'RECOVERY_PROOF_1234567890',
    consumedAt: 1000 }, claimedProof: proof() });
  assert.equal((await harness({ prepared, current: 1000 }).mechanism
    .execute({ request: {}, proof: null })).duplicate, true);
  const future = harness({ prepared, current: 999 });
  await assert.rejects(future.mechanism.execute({ request: {}, proof: null }), denied);
  assert.equal(future.events.some(value => Array.isArray(value)
    && ['clear', 'revoke', 'read'].includes(value[0])), false);
});

test('proof and operation binding quorum lock time and factor-reset drift fail closed', async () => {
  const cases = [
    { prepared: context({ approverUids: ['admin-1', 'admin-1'] }) },
    { prepared: context({ approverUids: ['admin-1', 'admin-target'] }) },
    { prepared: context({ lock: { operationId: 'f'.repeat(64), version: 1 } }) },
    { prepared: context({ stage: 'proof-consumed', executionStage:'claimed', proofClaim: { operationId, version: 1,
      expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'DIFFERENT_PROOF_1234567890',
      consumedAt: 1000 }, claimedProof: proof() }) },
    { prepared: context({ stage: 'proof-consumed', executionStage:'claimed', proofClaim: { operationId, version: 1,
      expectedState: 'consumed', nextState: 'consumed', claimedProofId: 'RECOVERY_PROOF_1234567890',
      consumedAt: 1101 }, claimedProof: proof() }) },
    { prepared: context({ idempotencyKey: 'short' }) },
    { prepared: context({ expiresAt: 999 }) }, { current: 1101 },
    { verified: proof({ verifiedAt: 899 }) },
    { verified: proof({ expiresAt: 1901 }) },
    { verified: proof({ operationId: 'f'.repeat(64) }) },
    { verified: proof({ verifierUid: 'other-provider' }) },
    { postUser: { uid: 'admin-target', disabled: false, emailVerified: true,
      multiFactor: { enrolledFactors: [{ uid: 'old', factorId: 'totp' }] } } },
    { postUser: { uid: 'other', disabled: false, emailVerified: true, multiFactor: { enrolledFactors: [] } } },
    { postUser: { uid: 'admin-target', disabled: 'false', emailVerified: true,
      multiFactor: { enrolledFactors: [] } } },
    { postUser: { uid: 'admin-target', disabled: false, emailVerified: false,
      multiFactor: { enrolledFactors: [] } } },
    { claim: false }, { confirm: false }
  ];
  for (const value of cases) await assert.rejects(harness(value).mechanism.execute({ request: {}, proof: {} }), denied);
});

test('failure ordering never clears factors before proof claim and every private failure is redacted', async () => {
  for (const fail of ['prepare', 'verify']) {
    const candidate = harness({ fail });
    await assert.rejects(candidate.mechanism.execute({ request: {}, proof: {} }), denied);
    assert.equal(candidate.events.some(value => Array.isArray(value) && value[0] === 'clear'), false);
  }
  const unclaimed = harness({ claim: false });
  await assert.rejects(unclaimed.mechanism.execute({ request: {}, proof: {} }), denied);
  assert.equal(unclaimed.events.some(value => Array.isArray(value) && value[0] === 'clear'), false);
  for (const fail of ['clear', 'revoke', 'read']) {
    await assert.rejects(harness({ fail }).mechanism.execute({ request: {}, proof: {} }), denied);
  }
  assert.throws(() => createPrivilegedFactorRecoveryMechanism({}), denied);
});

test('mechanism is local unwired and cannot activate profile or persist raw proof', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-recovery-mechanism.js', import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.doesNotMatch(index, /privileged-factor-recovery-mechanism|createPrivilegedFactorRecoveryMechanism/);
  assert.doesNotMatch(source, /enable|reenable|accountState|profileDisabled|\.set\(|\.update\(|firestore|firebase-admin/i);
  assert.match(source, /multiFactor:null/);
  assert.match(source, /ENROLL_NEW_FACTOR_REQUIRED/);
  assert.doesNotMatch(source, /audit.*input\.proof|proof:\s*input\.proof/i);
});
