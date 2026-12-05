import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import {consumerComposer} from './package9-recovery-event-consumer-fixture.mjs';

const require = createRequire(import.meta.url);
const { createPrivilegedFactorRecoveryProviderWorkflow } =
  require('../functions/privileged-factor-recovery-provider-workflow');
const { createPrivilegedFactorRecoveryProofIssuer } =
  require('../functions/privileged-factor-recovery-proof-issuer');
const { createPrivilegedFactorRecoveryAccessStore } =
  require('../functions/privileged-factor-recovery-access-store');
const { POLICY_VERSION, derivePrivilegedFactorOperationId } =
  require('../functions/privileged-factor-recovery-policy');
const {derivePrivilegedFactorRecoverySecurityEventId,createPrivilegedFactorRecoverySecurityEvent}=
  require('../functions/privileged-factor-recovery-security-event');
const {createPrivilegedFactorRecoveryEventConsumer}=
  require('../functions/privileged-factor-recovery-event-consumer');

const clone = value => value === undefined ? undefined : structuredClone(value);
const currentTime = 2_100_000_000;
const beforeFactors = [{ uid: 'old-factor', factorId: 'totp' }];
const denied = error => error?.code === 'permission-denied'
  && error.message === 'Privileged factor recovery provider denied.';

function makeOperation(action = 'lost-factor-recovery', idempotencyKey = 'PROVIDER_WORKFLOW_1234') {
  const operationId = derivePrivilegedFactorOperationId({ subjectUid: 'admin-target', subjectRole: 'admin',
    subjectAccessLevel: 'admin', action, oldFactorUid: 'old-factor',
    newFactor: { uid: 'new-factor', factorId: 'totp' }, beforeFactors,
    idempotencyKey });
  const operation = { policyVersion: POLICY_VERSION, operationId, requestFingerprint: operationId,
    idempotencyKey, subjectUid: 'admin-target', subjectRole: 'admin', subjectAccessLevel: 'admin', action,
    status: 'pending', version: 1, oldFactorUid: 'old-factor',
    newFactor: { uid: 'new-factor', factorId: 'totp' }, beforeFactors: clone(beforeFactors),
    approverUids: ['admin-1', 'admin-2'], createdBy: 'admin-1', createdAt: currentTime,
    expiresAt: currentTime + 900, attempts: 1, maxAttempts: 5, revokeRequired: true, result: null };
  return { operationId, wrapper: { schemaVersion: 'P9_FACTOR_TRANSACTION_V1', operation,
    stage: 'mechanism-required', confirmedFactors: clone(beforeFactors), claimedAttempts: 0 } };
}

class FakeDb {
  constructor(rows = {}) {
    this.rows = new Map(Object.entries(rows).map(([key, value]) => [key, clone(value)]));
    this.queue = Promise.resolve();
    this.throwAfterCommit = false;
    this.failCreatePath = null;
  }
  collection(name) {
    return { doc: id => ({ path: `${name}/${id}`, get: async () => ({
      exists: this.rows.has(`${name}/${id}`), data: () => clone(this.rows.get(`${name}/${id}`))
    }) }) };
  }
  async runTransaction(callback) {
    const run = this.queue.then(async () => {
      const work = new Map([...this.rows].map(([key, value]) => [key, clone(value)]));
      const tx = {
        get: async ref => ({ exists: work.has(ref.path), data: () => clone(work.get(ref.path)) }),
        create: (ref, value) => { if (ref.path === this.failCreatePath) throw Error('injected create failure');
          if (work.has(ref.path)) throw Error('collision'); work.set(ref.path, clone(value)); },
        update: (ref, value) => { if (!work.has(ref.path)) throw Error('missing');
          work.set(ref.path, { ...work.get(ref.path), ...clone(value) }); },
        set: (ref, value) => work.set(ref.path, clone(value))
      };
      const result = await callback(tx);
      this.rows = work;
      if (this.throwAfterCommit) { this.throwAfterCommit = false; throw Error('ambiguous'); }
      return result;
    });
    this.queue = run.catch(() => {});
    return run;
  }
}

function dependencies(db, overrides = {}) {
  let randomCounter = 1;
  const key = new Uint8Array(32).fill(71);
  const calls = [];
  return {
    calls,
    options: {
      db,
      pepperStore: {
        getActive: async () => ({ keyId: 'pepper-2026', key }),
        getById: async id => ({ keyId: id, key })
      },
      offlineVerifier: { verifyOperation: async input => { calls.push(clone(input));
        return { operationId: input.operationId, subjectUid: input.subjectUid,
          verifierUid: 'offline-verifier' }; } },
      randomBytes: length => new Uint8Array(length).fill(randomCounter++),
      now: () => currentTime,
      ...overrides
    }
  };
}
function seed(action = 'lost-factor-recovery', key = 'PROVIDER_WORKFLOW_1234') {
  const operation = makeOperation(action, key);
  return { operation, rows: { [`privilegedFactorOperations/${operation.operationId}`]: operation.wrapper } };
}
function recoveryInput(operation, recoveryCode) {
  return { operationId: operation.operationId, requestFingerprint: operation.operationId,
    subjectUid: 'admin-target', action: 'lost-factor-recovery', recoveryCode };
}

test('rotation returns ten high-entropy codes once and stores only keyed verifiers', async () => {
  const { rows } = seed();
  const db = new FakeDb(rows);
  const { options } = dependencies(db);
  const provider = createPrivilegedFactorRecoveryProviderWorkflow(options);
  const result = await provider.rotateRecoveryCodes({ subjectUid: 'admin-target' });
  assert.equal(result.generation, 1);
  assert.equal(result.recoveryCodes.length, 10);
  assert.equal(new Set(result.recoveryCodes).size, 10);
  result.recoveryCodes.forEach(code => assert.match(code, /^P9R1-[A-Za-z0-9_-]{16}-[A-Za-z0-9_-]{43}$/));
  const stored = db.rows.get('privilegedFactorRecoveryCodeSets/admin-target');
  assert.equal(stored.codes.length, 10);
  assert.equal(stored.codes.every(item => item.state === 'available' && item.verifier.length === 43), true);
  const serialized = JSON.stringify(stored);
  result.recoveryCodes.forEach(code => assert.equal(serialized.includes(code), false));
  assert.equal(serialized.includes(result.recoveryCodes[0].split('-').at(-1)), false);
  const eventId=derivePrivilegedFactorRecoverySecurityEventId({eventType:'ROTATION_COMPLETED',
    subjectUid:'admin-target',generation:1}),event=db.rows.get(`privilegedFactorRecoverySecurityEvents/${eventId}`);
  assert.deepEqual(event,{schemaVersion:'P9_RECOVERY_SECURITY_EVENT_V1',eventId,eventType:'ROTATION_COMPLETED',
    subjectUid:'admin-target',generation:1,status:'pending',createdAt:currentTime});
  assert.equal(JSON.stringify(event).includes(result.recoveryCodes[0]),false);
});

test('real rotation commit feeds the named local event consumer exactly once',async()=>{
  const db=new FakeDb(seed().rows),{options}=dependencies(db),provider=createPrivilegedFactorRecoveryProviderWorkflow(options),
    eventId=derivePrivilegedFactorRecoverySecurityEventId({eventType:'ROTATION_COMPLETED',
      subjectUid:'admin-target',generation:1}),eventPath=`privilegedFactorRecoverySecurityEvents/${eventId}`,
    {state,composer}=consumerComposer({subjectState:'active'}),consumer=createPrivilegedFactorRecoveryEventConsumer({db,composer});
  db.failCreatePath=eventPath;
  await assert.rejects(provider.rotateRecoveryCodes({subjectUid:'admin-target'}),denied);
  assert.equal(db.rows.has('privilegedFactorRecoveryCodeSets/admin-target'),false);
  assert.equal(db.rows.has(eventPath),false);
  await assert.rejects(consumer.consume({eventId}),error=>error?.code==='permission-denied');
  db.failCreatePath=null;
  const result=await provider.rotateRecoveryCodes({subjectUid:'admin-target'});
  state.subjectState='factor-recovery-pending';
  await assert.rejects(consumer.consume({eventId}),error=>error?.code==='permission-denied');
  assert.equal(db.rows.has(eventPath),true);
  assert.equal([...db.rows.keys()].some(key=>key.startsWith('privilegedFactorRecoveryPendingDeliveryEnvelopes/')),false);
  state.subjectState='active';
  assert.deepEqual(await consumer.consume({eventId}),{status:'CREATED',eventId});
  const before=JSON.stringify([...db.rows]);
  assert.deepEqual(await consumer.consume({eventId}),{status:'EXISTS',eventId});
  assert.equal(JSON.stringify([...db.rows]),before);
  state.routeSalt='drift';
  await assert.rejects(consumer.consume({eventId}),error=>error?.code==='permission-denied');
  assert.equal(JSON.stringify([...db.rows]),before);
  for(const code of result.recoveryCodes)assert.equal(before.includes(code),false);
});

test('ambiguous committed rotation preserves one event and a later rotation creates a new generation event',async()=>{
  const {rows}=seed(),db=new FakeDb(rows),{options}=dependencies(db),provider=createPrivilegedFactorRecoveryProviderWorkflow(options);
  db.throwAfterCommit=true;await assert.rejects(provider.rotateRecoveryCodes({subjectUid:'admin-target'}),denied);
  assert.equal(db.rows.get('privilegedFactorRecoveryCodeSets/admin-target').generation,1);
  const second=await provider.rotateRecoveryCodes({subjectUid:'admin-target'});assert.equal(second.generation,2);
  const ids=[1,2].map(generation=>derivePrivilegedFactorRecoverySecurityEventId({eventType:'ROTATION_COMPLETED',
    subjectUid:'admin-target',generation}));assert.equal(new Set(ids).size,2);
  for(const id of ids)assert.equal(db.rows.get(`privilegedFactorRecoverySecurityEvents/${id}`).status,'pending');
});

test('preexisting exact next-generation rotation event is corruption and leaves code set unchanged',async()=>{
  for(const withSet of [false,true]){const {rows}=seed(),db=new FakeDb(rows),{options}=dependencies(db),
      provider=createPrivilegedFactorRecoveryProviderWorkflow(options);if(withSet)await provider.rotateRecoveryCodes({subjectUid:'admin-target'});
    const generation=withSet?2:1,event=createPrivilegedFactorRecoverySecurityEvent({eventType:'ROTATION_COMPLETED',
      subjectUid:'admin-target',generation,createdAt:currentTime});db.rows.set(
      `privilegedFactorRecoverySecurityEvents/${event.eventId}`,event);const before=JSON.stringify([...db.rows]);
    await assert.rejects(provider.rotateRecoveryCodes({subjectUid:'admin-target'}),denied);
    assert.equal(JSON.stringify([...db.rows]),before);}
});

test('one code atomically produces the exact issuer projection and supports ambiguous retry', async () => {
  const { operation, rows } = seed();
  const db = new FakeDb(rows);
  const { options } = dependencies(db);
  const provider = createPrivilegedFactorRecoveryProviderWorkflow(options);
  const access = createPrivilegedFactorRecoveryAccessStore(options);
  const capability = await access.issueCapability({ operationId: operation.operationId,
    subjectUid: 'admin-target', action: 'lost-factor-recovery', actorUid: 'admin-1' });
  const rotated = await provider.rotateRecoveryCodes({ subjectUid: 'admin-target' });
  const input = recoveryInput(operation, rotated.recoveryCodes[0]);
  db.throwAfterCommit = true;
  await assert.rejects(provider.verifyRecoveryCode(input), denied);
  const outcome = await provider.verifyRecoveryCode(input);
  assert.deepEqual(outcome, { operationId: operation.operationId,
    requestFingerprint: operation.operationId, subjectUid: 'admin-target',
    action: 'lost-factor-recovery', kind: 'recovery-code', verifierUid: 'pal-recovery-code-v1' });
  const set = db.rows.get('privilegedFactorRecoveryCodeSets/admin-target');
  assert.equal(set.codes.filter(item => item.state === 'consumed').length, 1);
  assert.equal(set.codes.find(item => item.state === 'consumed').consumedByOperationId, operation.operationId);
  const claim = db.rows.get(`privilegedFactorRecoveryProviderClaims/${operation.operationId}`);
  assert.equal(claim.kind, 'recovery-code');
  assert.equal(JSON.stringify(claim).includes(rotated.recoveryCodes[0]), false);
  const issuer = createPrivilegedFactorRecoveryProofIssuer({ db, pepperStore: options.pepperStore,
    randomBytes: () => new Uint8Array(32).fill(99), now: () => currentTime });
  const issued = await issuer.issue({ ...outcome, capability: capability.capability });
  assert.match(issued.proofId, /^[A-Za-z0-9_-]{43}$/);
});

test('rotation invalidates every earlier code and one code cannot authorize another operation', async () => {
  const first = seed();
  const second = makeOperation('lost-factor-recovery', 'PROVIDER_WORKFLOW_5678');
  const db = new FakeDb({ ...first.rows,
    [`privilegedFactorOperations/${second.operationId}`]: second.wrapper });
  const { options } = dependencies(db);
  const provider = createPrivilegedFactorRecoveryProviderWorkflow(options);
  const old = await provider.rotateRecoveryCodes({ subjectUid: 'admin-target' });
  const fresh = await provider.rotateRecoveryCodes({ subjectUid: 'admin-target' });
  assert.equal(fresh.generation, 2);
  await assert.rejects(provider.verifyRecoveryCode(recoveryInput(first.operation, old.recoveryCodes[0])), denied);
  await provider.verifyRecoveryCode(recoveryInput(first.operation, fresh.recoveryCodes[0]));
  await assert.rejects(provider.verifyRecoveryCode(recoveryInput(second, fresh.recoveryCodes[0])), denied);
  assert.equal(db.rows.has(`privilegedFactorRecoveryProviderClaims/${second.operationId}`), false);
});

test('bad code pepper schema chronology and extra browser authority fail before consumption', async () => {
  const cases = [
    ({ input }) => { input.recoveryCode = input.recoveryCode.slice(0, -1) + 'A'; },
    ({ input }) => { input.verifierUid = 'browser-choice'; },
    ({ db }) => { db.rows.get('privilegedFactorRecoveryCodeSets/admin-target').extra = true; },
    ({ options }) => { options.pepperStore.getById = async () => ({ keyId: 'wrong-key', key: new Uint8Array(32) }); },
    ({ options }) => { options.now = () => currentTime + 901; }
  ];
  for (const mutate of cases) {
    const { operation, rows } = seed();
    const db = new FakeDb(rows);
    const env = dependencies(db);
    const provider = createPrivilegedFactorRecoveryProviderWorkflow(env.options);
    const rotated = await provider.rotateRecoveryCodes({ subjectUid: 'admin-target' });
    const input = recoveryInput(operation, rotated.recoveryCodes[0]);
    mutate({ input, db, options: env.options });
    const candidate = createPrivilegedFactorRecoveryProviderWorkflow(env.options);
    await assert.rejects(candidate.verifyRecoveryCode(input), denied);
    assert.equal(db.rows.has(`privilegedFactorRecoveryProviderClaims/${operation.operationId}`), false);
    const set = db.rows.get('privilegedFactorRecoveryCodeSets/admin-target');
    if (set.codes) assert.equal(set.codes.some(item => item.state === 'consumed'), false);
  }
});

test('offline verification derives the exact issuer projection from one server-owned operation lookup', async () => {
  const { operation, rows } = seed('emergency-recovery');
  const db = new FakeDb(rows);
  const env = dependencies(db);
  const provider = createPrivilegedFactorRecoveryProviderWorkflow(env.options);
  const input = { operationId: operation.operationId, requestFingerprint: operation.operationId,
    subjectUid: 'admin-target', action: 'emergency-recovery', authorizedVerifierUid:'offline-verifier' };
  assert.deepEqual(await provider.verifyOfflineIdentity(input), { operationId: operation.operationId,
    requestFingerprint: operation.operationId, subjectUid: 'admin-target', action: 'emergency-recovery',
    kind: 'offline-identity', verifierUid: 'offline-verifier' });
  assert.deepEqual(env.calls, [{ operationId: operation.operationId, subjectUid: 'admin-target' }]);
  const claim=db.rows.get('privilegedFactorRecoveryProviderClaims/'+operation.operationId);
  assert.deepEqual(claim,{schemaVersion:'P9_OFFLINE_IDENTITY_CLAIM_V1',operationId:operation.operationId,
    requestFingerprint:operation.operationId,subjectUid:'admin-target',action:'emergency-recovery',
    kind:'offline-identity',verifierUid:'offline-verifier',verifiedAt:currentTime,expiresAt:currentTime+300});
  await assert.rejects(provider.verifyOfflineIdentity({ ...input, verifierUid: 'browser-choice' }), denied);
  assert.equal(env.calls.length, 1);
});

test('offline provider claim survives an ambiguous commit and only exact verifier replay',async()=>{
  const seeded=seed('emergency-recovery'),operation=seeded.operation,db=new FakeDb(seeded.rows),env=dependencies(db);
  const provider=createPrivilegedFactorRecoveryProviderWorkflow(env.options);
  const input={operationId:operation.operationId,requestFingerprint:operation.operationId,
    subjectUid:'admin-target',action:'emergency-recovery',authorizedVerifierUid:'offline-verifier'};db.throwAfterCommit=true;
  await assert.rejects(provider.verifyOfflineIdentity(input),denied);
  assert.deepEqual(await provider.verifyOfflineIdentity(input),{operationId:operation.operationId,
    requestFingerprint:operation.operationId,subjectUid:'admin-target',action:'emergency-recovery',
    kind:'offline-identity',verifierUid:'offline-verifier'});
  assert.equal(env.calls.length,1);
  assert.equal([...db.rows.keys()].filter(key=>key==='privilegedFactorRecoveryProviderClaims/'+operation.operationId).length,1);
});

test('expired emergency operation denies before calling the offline verifier',async()=>{
  const seeded=seed('emergency-recovery'),db=new FakeDb(seeded.rows),env=dependencies(db,{now:()=>currentTime+901});
  const provider=createPrivilegedFactorRecoveryProviderWorkflow(env.options);
  await assert.rejects(provider.verifyOfflineIdentity({operationId:seeded.operation.operationId,
    requestFingerprint:seeded.operation.operationId,subjectUid:'admin-target',action:'emergency-recovery',
    authorizedVerifierUid:'offline-verifier'}),denied);
  assert.equal(env.calls.length,0);
});

test('offline verifier cannot be the subject approvers or recovery-code provider', async () => {
  for (const verifierUid of ['admin-target', 'admin-1', 'admin-2', 'pal-recovery-code-v1']) {
    const { operation, rows } = seed('emergency-recovery');
    const db = new FakeDb(rows);
    const env = dependencies(db, { offlineVerifier: { verifyOperation: async input => ({
      operationId: input.operationId, subjectUid: input.subjectUid, verifierUid }) } });
    const provider = createPrivilegedFactorRecoveryProviderWorkflow(env.options);
    await assert.rejects(provider.verifyOfflineIdentity({ operationId: operation.operationId,
      requestFingerprint: operation.operationId, subjectUid: 'admin-target',
      action: 'emergency-recovery', authorizedVerifierUid:verifierUid }), denied);
  }
});

test('provider workflow is local unwired and has no secret source logging query or proof write', () => {
  const source = fs.readFileSync(new URL('../functions/privileged-factor-recovery-provider-workflow.js',
    import.meta.url), 'utf8');
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.doesNotMatch(index, /privileged-factor-recovery-provider-workflow|createPrivilegedFactorRecoveryProviderWorkflow/);
  assert.doesNotMatch(source, /firebase-admin|firebase-functions|onCall|onRequest|process\.env|defineSecret|console\.|logger\.|\.where\(|\.list/i);
  assert.doesNotMatch(source, /privilegedFactorRecoveryProofs|privilegedFactorRecoveryProofIssuance/);
  assert.match(source, /timingSafeEqual/);
  assert.match(source, /pepperStore\.getById/);
});
