import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createFixtureSafety, createTransactionBoundary } from './package9-recovery-delivery-fixture-safety.mjs';

// Reviewed local E/K/L/M/N/P bytes. This matrix is preparation, not emulator credit.
const provenance = Object.freeze({
  'privileged-factor-recovery-security-event.js': '8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe',
  'privileged-factor-recovery-recipient-authority.js': 'ccc6db7b45aac1546c1e7318cba5db2ffea1c01e7a5257d43fa0fd31b007656e',
  'privileged-factor-recovery-route-policy.js': 'a92d516daa8305568c2d42c6e050b5fa59cd6749934b2bf71f3214590af17fd8',
  'privileged-factor-recovery-delivery-envelope.js': 'a183eaca9ed896755ddb82d704b1e7256f97f54672ec285801103188ee0a6654',
  'privileged-factor-recovery-pending-envelope-store.js': '93e66f5c994fc80d0e256b6c94273c86058c3b47a3562987431256b06fa80494',
  'privileged-factor-recovery-delivery-job-store.js': '573e64dc34df0e2e145018c487d0406e11aac15058f4be21a66cfa2a8ca94d31',
  'privileged-factor-recovery-transport-contract.js': '47742a7c2ed9409c10c707517c6c07bed596185e2edb4b6d73f863ac3006681d',
  'privileged-factor-recovery-accepted-receipt-store.js': '5d5267c00c3b8e30d78ff667f565727e857ce14e958cb065e27caff1f4cbf90a',
  'privileged-factor-recovery-dispatch-intent-store.js': '36e0ddebb996f6d65fefd1accf5dc845b25ab9b94ee6e18223e65d8019cb5c0a',
  'privileged-factor-recovery-transport-identity.js': '5fb9bfc995f45c75bc70a94d23a02830d80852e474bb05c44a7f0395958fdcd8',
  'privileged-factor-recovery-accepted-receipt-evidence.js': '7886aebbcf0e60d018dc9e690cbf290ebd9b7b5e974a40a2ae29b21853ee8f30'
});
const reviewedHost = '127.0.0.1:8091';
const projectId = 'demo-pal-package9-recovery-delivery';
const host = process.env.FIRESTORE_EMULATOR_HOST || '';
const inherited = ['GCLOUD_PROJECT', 'GOOGLE_CLOUD_PROJECT', 'FIREBASE_PROJECT_ID'];
if (host && host !== reviewedHost) throw new Error('Q refuses unreviewed emulator host.');
for (const name of inherited) if (process.env[name] && process.env[name] !== projectId) {
  throw new Error(`Q refuses unreviewed project from ${name}.`);
}
if (process.env.FIREBASE_CONFIG) {
  let config;
  try { config = JSON.parse(process.env.FIREBASE_CONFIG); } catch { throw new Error('Q refuses non-JSON FIREBASE_CONFIG.'); }
  if (config.projectId && config.projectId !== projectId) throw new Error('Q refuses FIREBASE_CONFIG project.');
}
const require = createRequire(import.meta.url);
for (const [name, digest] of Object.entries(provenance)) {
  const bytes = fs.readFileSync(new URL(`../../functions/${name}`, import.meta.url));
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), digest, name);
}
const events = require('../../functions/privileged-factor-recovery-security-event');
const authorities = require('../../functions/privileged-factor-recovery-recipient-authority');
const routes = require('../../functions/privileged-factor-recovery-route-policy');
const envelopes = require('../../functions/privileged-factor-recovery-delivery-envelope');
const pending = require('../../functions/privileged-factor-recovery-pending-envelope-store');
const jobs = require('../../functions/privileged-factor-recovery-delivery-job-store');
const transport = require('../../functions/privileged-factor-recovery-transport-contract');
const receipts = require('../../functions/privileged-factor-recovery-accepted-receipt-store');
const intents = require('../../functions/privileged-factor-recovery-dispatch-intent-store');
const identity = require('../../functions/privileged-factor-recovery-transport-identity');
const T = 3_700_000_100;
const clone = value => structuredClone(value);
const denied = error => error?.code === 'permission-denied';
const sha = value => crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');

function loadAdmin() {
  const root = process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if (!root || !path.isAbsolute(root)) throw new Error('Q requires the reviewed absolute dependency root.');
  return require(path.join(root, 'node_modules', 'firebase-admin'));
}

function fixturePlan(db, label) {
  const operationId = sha(['Q_RECOVERY_DELIVERY_MATRIX_V1', label]);
  const event = events.createPrivilegedFactorRecoverySecurityEvent({
    eventType: 'RECOVERY_STARTED', operationId, subjectUid: 'target',
    action: 'lost-factor-recovery', createdAt: T - 100
  });
  const controls = {
    routeRefs: { 'admin-a': '1'.repeat(64), 'admin-b': '2'.repeat(64), target: '3'.repeat(64) },
    profiles: {
      target: { uid: 'target', role: 'admin', accessLevel: 'admin', accountState: 'factor-recovery-pending', disabled: true },
      'admin-a': { uid: 'admin-a', role: 'admin', accessLevel: 'admin', accountState: 'active', disabled: false },
      'admin-b': { uid: 'admin-b', role: 'admin', accessLevel: 'admin', accountState: 'active', disabled: false }
    }
  };
  const users = Object.fromEntries(Object.keys(controls.profiles).map(uid =>
    [uid, { uid, disabled: false, emailVerified: true }]));
  const authority = authorities.createPrivilegedFactorRecoveryRecipientAuthority({
    securityRecipientUids: ['admin-a', 'admin-b'],
    readProfileProjection: async uid => controls.profiles[uid],
    readAuthUserProjection: async uid => users[uid]
  });
  const routePolicy = routes.createPrivilegedFactorRecoveryRoutePolicy({
    recipientAuthority: authority,
    readRouteProjection: async (recipientUid, routeKind) => ({
      recipientUid, routeKind, routeRef: controls.routeRefs[recipientUid], status: 'active', verified: true, version: 1
    })
  });
  const composer = envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({ routePolicy });
  return { event, controls, composer };
}

async function withFixture(db, label, exercise) {
  const plan = fixturePlan(db, label);
  const { event, controls, composer } = plan;
  const set = await composer.compose(event);
  const envelope = set[0];
  const jobId = identity.derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId);
  const key = identity.derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope);
  const ref = (collection, id) => db.collection(collection).doc(id);
  const paths = new Map();
  const add = (doc, owns) => {
    assert.equal(paths.has(doc.path), false);
    paths.set(doc.path, { doc, owns });
    return doc;
  };
  const eventRef = add(ref(pending.EVENT_COLLECTION, event.eventId), value => value.eventId === event.eventId);
  const manifestRef = add(ref(pending.MANIFEST_COLLECTION, event.eventId), value => value.eventId === event.eventId);
  const envelopeRefs = set.map(row => add(ref(pending.ENVELOPE_COLLECTION, row.envelopeId),
    value => value.eventId === event.eventId && value.envelopeId === row.envelopeId));
  const jobRef = add(ref(jobs.JOB_COLLECTION, jobId), value => value.eventId === event.eventId && value.jobId === jobId);
  const intentRefs = Array.from({ length: 3 }, (_, index) => {
    const id = sha([intents.INTENT_SCHEMA, jobId, index + 1]);
    return add(ref(intents.INTENT_COLLECTION, id), value => value.eventId === event.eventId && value.intentId === id);
  });
  const requestIds = Array.from({ length: 3 }, (_, index) => {
    const raw = Buffer.from(new Uint8Array(32).fill(index + 1)).toString('base64url');
    const leaseTokenHash = sha([jobs.JOB_SCHEMA, jobId, envelope.envelopeId, raw]);
    return identity.derivePrivilegedFactorRecoveryRequestId(key, {
      schemaVersion: jobs.JOB_SCHEMA, jobId, attempts: index + 1, leaseTokenHash,
      leaseStartedAt: T + 31 * index, leaseExpiresAt: T + 31 * index + 30
    });
  });
  const receiptRefs = requestIds.map(id => add(ref(receipts.RECEIPT_COLLECTION, id), value => value.requestId === id));
  const committed = new Map();
  const { wrapped, fault } = createTransactionBoundary(db, committed);
  const safety = createFixtureSafety(db, [...paths.values()], committed);
  await safety.preflight();
  let clock = T;
  let random = 1;
  const clockNow = () => clock;
  const pendingStore = pending.createPrivilegedFactorRecoveryPendingEnvelopeStore({ db: wrapped, composer });
  const jobStore = jobs.createPrivilegedFactorRecoveryDeliveryJobStore({
    db: wrapped, composer, randomBytes: length => new Uint8Array(length).fill(random++), now: clockNow, leaseSeconds: 30
  });
  const intentStore = intents.createPrivilegedFactorRecoveryDispatchIntentStore({ db: wrapped, composer, now: clockNow });
  const receiptStore = receipts.createPrivilegedFactorRecoveryAcceptedReceiptStore({ db: wrapped, composer, now: clockNow });
  const transportContract = transport.createPrivilegedFactorRecoveryTransportContract({ now: clockNow });
  const op = { event, envelopeId: envelope.envelopeId };
  const read = async doc => { const snapshot = await doc.get(); return snapshot.exists ? snapshot.data() : null; };
  const currentInput = async lease => {
    const job = await read(jobRef);
    const request = transportContract.createRequest({ event, envelopes: set, envelopeId: envelope.envelopeId, job,
      leaseToken: lease.leaseToken });
    assert.ok(requestIds.includes(request.requestId), 'request reference was preflighted');
    return { event, envelopeId: envelope.envelopeId, job, leaseToken: lease.leaseToken, request };
  };
  try {
    await safety.seedCreate(eventRef, event);
    assert.equal((await pendingStore.persist(event)).status, 'CREATED');
    assert.equal((await jobStore.prepare(op)).status, 'CREATED');
    const lease = await jobStore.lease(op);
    assert.equal(lease.status, 'LEASED');
    const input = await currentInput(lease);
    assert.equal(input.request.requestId, requestIds[0]);
    await exercise({ event, controls, set, envelope, op, lease, input, jobStore, intentStore, receiptStore,
      eventRef, manifestRef, envelopeRefs, jobRef, intentRefs, receiptRefs, read,
      replace: safety.replaceOwned, create: safety.createOwned, remove: safety.deleteOwned, fault, committed,
      currentInput, setClock: value => { clock = value; } });
  } finally {
    if (safety.seedCommitted) await safety.cleanup();
  }
}

test('Q real Firestore K/L/M/N/P consolidated matrix (prepared; emulator unrun)',
  { skip: !host }, async () => {
    const admin = loadAdmin();
    const app = admin.initializeApp({ projectId }, `pal-q-${Date.now()}`);
    const db = app.firestore();
    try {
      await withFixture(db, 'simultaneous-intent', async f => {
        const results = await Promise.all([f.intentStore.register(f.input), f.intentStore.register(f.input)]);
        assert.deepEqual(results.map(row => row.status).sort(), ['CREATED', 'EXISTS']);
        assert.equal((await f.read(f.intentRefs[0])).requestId, f.input.request.requestId);
        assert.equal(await f.read(f.intentRefs[1]), null);
        assert.equal((await f.intentStore.register(f.input)).status, 'EXISTS');
      });
      await withFixture(db, 'later-lease', async f => {
        const first = await f.intentStore.register(f.input);
        const immutable = await f.read(f.intentRefs[0]);
        f.setClock(f.lease.leaseExpiresAt + 1);
        assert.equal((await f.intentStore.register(f.input)).status, 'EXISTS');
        const secondLease = await f.jobStore.lease(f.op);
        assert.equal(secondLease.status, 'LEASED');
        const second = await f.currentInput(secondLease);
        assert.deepEqual(await f.intentStore.register(second), {
          status: 'RECONCILIATION_REQUIRED', intentId: first.intentId,
          automaticRetry: false, dispatchAuthorized: false
        });
        assert.deepEqual(await f.read(f.intentRefs[0]), immutable);
        assert.equal(await f.read(f.intentRefs[1]), null);
      });
      for (const drift of ['event', 'manifest', 'envelope', 'job', 'authority', 'route']) {
        await withFixture(db, `drift-${drift}`, async f => {
          if (drift === 'authority') f.controls.profiles['admin-a'].accountState = 'disabled';
          else if (drift === 'route') f.controls.routeRefs['admin-a'] = 'f'.repeat(64);
          else {
            const doc = drift === 'event' ? f.eventRef : drift === 'manifest' ? f.manifestRef
              : drift === 'envelope' ? f.envelopeRefs[0] : f.jobRef;
            const value = await f.read(doc);
            if (drift === 'event') value.createdAt++;
            if (drift === 'manifest') value.routeSetId = 'f'.repeat(64);
            if (drift === 'envelope') value.title += ' drift';
            if (drift === 'job') value.leaseTokenHash = 'f'.repeat(64);
            const original = await f.read(doc);
            await f.replace(doc, original, value);
          }
          await assert.rejects(f.intentStore.register(f.input), denied);
          assert.equal(await f.read(f.intentRefs[0]), null);
        });
      }
      for (const collision of ['later', 'mixed', 'corrupt']) {
        await withFixture(db, `intent-${collision}`, async f => {
          await f.intentStore.register(f.input);
          const first = await f.read(f.intentRefs[0]);
          if (collision === 'corrupt') await f.replace(f.intentRefs[0], first, { ...first, requestId: 'f'.repeat(64) });
          else if (collision === 'later') {
            await f.create(f.intentRefs[1], { ...first, intentId: f.intentRefs[1].id, attempt: 2 });
          } else {
            f.setClock(f.lease.leaseExpiresAt + 1);
            const nextLease = await f.jobStore.lease(f.op);
            assert.equal(nextLease.status, 'LEASED');
            const next = await f.currentInput(nextLease);
            await f.create(f.intentRefs[1], { ...first, intentId: f.intentRefs[1].id,
              requestId: next.request.requestId, attempt: 2, leaseTokenHash: next.job.leaseTokenHash,
              leaseStartedAt: next.job.leaseStartedAt, leaseExpiresAt: next.job.leaseExpiresAt,
              recordedAt: next.job.leaseStartedAt });
            await assert.rejects(f.intentStore.register(next), denied);
          }
          if (collision !== 'mixed') await assert.rejects(f.intentStore.register(f.input), denied);
        });
      }
      await withFixture(db, 'accepted-completion', async f => {
        const providerResult = { deliveryIdempotencyKey: f.input.request.deliveryIdempotencyKey,
          requestId: f.input.request.requestId, attempt: f.input.request.attempt,
          status: 'accepted', providerRef: 'a'.repeat(64) };
        const completion = { ...f.input, providerResult };
        assert.equal((await f.receiptStore.complete(completion)).status, 'CREATED');
        assert.equal((await f.read(f.jobRef)).status, 'delivered');
        assert.equal((await f.read(f.receiptRefs[0])).requestId, f.input.request.requestId);
        const committed = await f.read(f.receiptRefs[0]);
        f.setClock(f.lease.leaseExpiresAt + 1);
        assert.equal((await f.receiptStore.complete(completion)).status, 'EXISTS');
        assert.deepEqual(await f.read(f.receiptRefs[0]), committed);
        await assert.rejects(f.intentStore.register(f.input), denied);
      });
      for (const partial of ['receipt-only', 'delivered-only']) {
        await withFixture(db, partial, async f => {
          const original = await f.read(f.jobRef);
          const providerResult = { deliveryIdempotencyKey: f.input.request.deliveryIdempotencyKey,
            requestId: f.input.request.requestId, attempt: f.input.request.attempt,
            status: 'accepted', providerRef: 'a'.repeat(64) };
          const completion = { ...f.input, providerResult };
          assert.equal((await f.receiptStore.complete(completion)).status, 'CREATED');
          if (partial === 'receipt-only') await f.replace(f.jobRef, await f.read(f.jobRef), original);
          else await f.remove(f.receiptRefs[0], await f.read(f.receiptRefs[0]));
          await assert.rejects(f.receiptStore.complete(completion), denied);
          await assert.rejects(f.intentStore.register(f.input), denied);
        });
      }
      await withFixture(db, 'callback-retry', async f => {
        const before = f.fault.callbackRuns;
        f.fault.retryCallbackOnce = true;
        assert.equal((await f.intentStore.register(f.input)).status, 'CREATED');
        assert.ok(f.fault.callbackRuns - before >= 2, 'actual transaction callback repeated');
        assert.equal((await f.intentStore.register(f.input)).status, 'EXISTS');
        assert.equal(await f.read(f.intentRefs[1]), null);
      });
      await withFixture(db, 'response-loss', async f => {
        f.fault.loseResponseOnce = true;
        assert.equal((await f.intentStore.register(f.input)).status, 'EXISTS');
        assert.equal((await f.intentStore.register(f.input)).status, 'EXISTS');
        assert.equal(await f.read(f.intentRefs[1]), null);
      });
      await withFixture(db, 'completion-response-loss', async f => {
        const providerResult = { deliveryIdempotencyKey: f.input.request.deliveryIdempotencyKey,
          requestId: f.input.request.requestId, attempt: f.input.request.attempt,
          status: 'accepted', providerRef: 'a'.repeat(64) };
        const completion = { ...f.input, providerResult };
        f.fault.loseResponseOnce = true;
        assert.equal((await f.receiptStore.complete(completion)).status, 'EXISTS');
        const committed = await f.read(f.receiptRefs[0]);
        assert.equal((await f.receiptStore.complete(completion)).status, 'EXISTS');
        assert.deepEqual(await f.read(f.receiptRefs[0]), committed);
        assert.equal((await f.read(f.jobRef)).status, 'delivered');
      });
      // This marker is deliberately unavailable to an ordinary no-host test run.
      process.stdout.write('PAL_PACKAGE9_RECOVERY_DELIVERY_MATRIX_COMPLETE\n');
    } finally {
      await app.delete();
    }
  });
