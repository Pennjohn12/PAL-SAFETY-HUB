import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createFixtureSafety, createTransactionBoundary } from './security-emulator/package9-recovery-delivery-fixture-safety.mjs';

const read = name => fs.readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const sha = name => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${name}`, import.meta.url))).digest('hex');
const pinned = Object.freeze({
  'firebase.package9.recovery-delivery-emulator.json': '352c7f4b7334dd98f81fbd05bc1b7a53a4bccceaa805cd629a2b06ec1d3b2ee9',
  'firestore.package9.factor-demo.rules': '7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9',
  'tests/security-emulator/package9-recovery-delivery.emulator.test.mjs': '65da99bc596a2fe76f73672e505533a469ca84409fc313d019317410d8c93a66',
  'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs': '33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  'functions/privileged-factor-recovery-security-event.js': '8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe',
  'functions/privileged-factor-recovery-recipient-authority.js': 'ccc6db7b45aac1546c1e7318cba5db2ffea1c01e7a5257d43fa0fd31b007656e',
  'functions/privileged-factor-recovery-route-policy.js': 'a92d516daa8305568c2d42c6e050b5fa59cd6749934b2bf71f3214590af17fd8',
  'functions/privileged-factor-recovery-delivery-envelope.js': 'a183eaca9ed896755ddb82d704b1e7256f97f54672ec285801103188ee0a6654',
  'functions/privileged-factor-recovery-pending-envelope-store.js': '93e66f5c994fc80d0e256b6c94273c86058c3b47a3562987431256b06fa80494',
  'functions/privileged-factor-recovery-delivery-job-store.js': '573e64dc34df0e2e145018c487d0406e11aac15058f4be21a66cfa2a8ca94d31',
  'functions/privileged-factor-recovery-transport-contract.js': '47742a7c2ed9409c10c707517c6c07bed596185e2edb4b6d73f863ac3006681d',
  'functions/privileged-factor-recovery-accepted-receipt-store.js': '5d5267c00c3b8e30d78ff667f565727e857ce14e958cb065e27caff1f4cbf90a',
  'functions/privileged-factor-recovery-dispatch-intent-store.js': '36e0ddebb996f6d65fefd1accf5dc845b25ab9b94ee6e18223e65d8019cb5c0a',
  'functions/privileged-factor-recovery-transport-identity.js': '5fb9bfc995f45c75bc70a94d23a02830d80852e474bb05c44a7f0395958fdcd8',
  'functions/privileged-factor-recovery-accepted-receipt-evidence.js': '7886aebbcf0e60d018dc9e690cbf290ebd9b7b5e974a40a2ae29b21853ee8f30'
});

test('Q exact local config and reviewed source provenance are pinned', () => {
  const matrix = read('tests/security-emulator/package9-recovery-delivery.emulator.test.mjs');
  for (const [name, digest] of Object.entries(pinned)) {
    assert.equal(sha(name), digest, name);
    if (name.startsWith('functions/')) assert.ok(matrix.includes(digest), name);
  }
  const config = JSON.parse(read('firebase.package9.recovery-delivery-emulator.json'));
  assert.deepEqual(config.emulators.firestore, { host: '127.0.0.1', port: 8091 });
  assert.deepEqual(config.emulators.hub, { host: '127.0.0.1', port: 4411 });
  assert.equal(config.emulators.ui.enabled, false);
  assert.equal(config.emulators.singleProjectMode, true);
  assert.equal(config.firestore.rules, 'firestore.package9.factor-demo.rules');
  assert.match(read('firestore.package9.factor-demo.rules'), /allow read, write: if false/);
  for (const surface of ['auth', 'storage', 'functions']) assert.equal(Object.hasOwn(config.emulators, surface), false);
  assert.equal(Object.hasOwn(config, 'functions'), false);
});

test('Q is a no-host skip and narrow named-document matrix, not a runner or activation', () => {
  const matrix = read('tests/security-emulator/package9-recovery-delivery.emulator.test.mjs');
  const fixture = read('tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs');
  const boundary = `${matrix}\n${fixture}`;
  for (const marker of ['demo-pal-package9-recovery-delivery', '127.0.0.1:8091',
    'skip: !host', 'fixture collision', 'cleanup refused', 'exact final absence',
    'createTransactionBoundary', 'Q_SYNTHETIC_RETRY_ABORT', 'Q_SYNTHETIC_POST_COMMIT_RESPONSE_LOSS',
    'Promise.all([f.intentStore.register', 'RECONCILIATION_REQUIRED', 'receipt-only', 'delivered-only',
    'PAL_PACKAGE9_RECOVERY_DELIVERY_MATRIX_COMPLETE']) assert.ok(boundary.includes(marker), marker);
  for (const name of ['pendingStore.persist', 'jobStore.prepare', 'jobStore.lease',
    'intentStore.register', 'receiptStore.complete']) assert.ok(matrix.includes(name), name);
  assert.equal((matrix.match(/^test\(/gm) || []).length, 1);
  assert.doesNotMatch(boundary, /recursiveDelete|clearFirestore|\.where\(|\.limit\(|\.orderBy\(|\.listDocuments\(/);
  assert.doesNotMatch(boundary, /firebase deploy|firebase login|gcloud auth|https:\/\/|sendMail|sendSms|fetch\(/i);
});

class FixtureDb {
  rows = new Map();
  beforeTransaction = null;
  doc(path) {
    return { path, get: async () => this.snapshot(this.rows, path) };
  }
  snapshot(rows, path) {
    return { exists: rows.has(path), data: () => structuredClone(rows.get(path)) };
  }
  async runTransaction(callback) {
    if (this.beforeTransaction) {
      const action = this.beforeTransaction;
      this.beforeTransaction = null;
      action();
    }
    const staged = new Map([...this.rows].map(([key, value]) => [key, structuredClone(value)]));
    const tx = {
      get: async ref => this.snapshot(staged, ref.path),
      create: (ref, value) => {
        if (staged.has(ref.path)) throw Object.assign(new Error('ALREADY_EXISTS'), { code: 6 });
        staged.set(ref.path, structuredClone(value));
      },
      set: (ref, value) => staged.set(ref.path, structuredClone(value)),
      update: (ref, patch) => staged.set(ref.path, { ...staged.get(ref.path), ...structuredClone(patch) }),
      delete: ref => staged.delete(ref.path)
    };
    const result = await callback(tx);
    this.rows = staged;
    return result;
  }
}

test('Q fixture seed collision never adopts or deletes a competing row', async () => {
  const db = new FixtureDb(), doc = db.doc('events/fixed-q'), committed = new Map();
  const fixture = createFixtureSafety(db, [{ doc, owns: value => value.owner === 'q' }], committed);
  await fixture.preflight();
  db.rows.set(doc.path, { owner: 'other' });
  await assert.rejects(fixture.seedCreate(doc, { owner: 'q' }), /seed collision/);
  await assert.rejects(fixture.cleanup(), /cleanup refused/);
  assert.deepEqual(db.rows.get(doc.path), { owner: 'other' });
});

test('Q fixture transactional cleanup refuses replacement after its snapshot read', async () => {
  const db = new FixtureDb(), doc = db.doc('events/fixed-q'), committed = new Map();
  const fixture = createFixtureSafety(db, [{ doc, owns: value => value.owner === 'q' }], committed);
  await fixture.preflight();
  await fixture.seedCreate(doc, { owner: 'q', value: 1 });
  db.beforeTransaction = () => db.rows.set(doc.path, { owner: 'other', value: 2 });
  await assert.rejects(fixture.cleanup(), /cleanup replacement refused/);
  assert.deepEqual(db.rows.get(doc.path), { owner: 'other', value: 2 });
});

test('Q fixture exact replacement and happy-path cleanup leave final absence', async () => {
  const db = new FixtureDb(), doc = db.doc('events/fixed-q'), committed = new Map();
  const fixture = createFixtureSafety(db, [{ doc, owns: value => value.owner === 'q' }], committed);
  await fixture.preflight();
  await fixture.seedCreate(doc, { owner: 'q', value: 1 });
  await fixture.replaceOwned(doc, { owner: 'q', value: 1 }, { owner: 'q', value: 2 });
  await fixture.cleanup();
  assert.equal(db.rows.has(doc.path), false);
});

test('Q aborted callback create and update cannot authorize matching-ID competitor deletion', async () => {
  for (const mode of ['create', 'update']) {
    const db = new FixtureDb(), event = db.doc('events/fixed-q'), intent = db.doc('intents/fixed-q');
    const committed = new Map(), fixture = createFixtureSafety(db, [
      { doc: event, owns: value => value.owner === 'q' },
      { doc: intent, owns: value => value.eventId === 'q' && value.intentId === 'fixed-q' }
    ], committed);
    await fixture.preflight();
    await fixture.seedCreate(event, { owner: 'q', version: 1 });
    const { wrapped } = createTransactionBoundary(db, committed);
    await assert.rejects(wrapped.runTransaction(async tx => {
      if (mode === 'create') tx.create(intent, { eventId: 'q', intentId: 'fixed-q', version: 1 });
      else { await tx.get(event); tx.update(event, { version: 2 }); }
      throw new Error('Q_ABORTED_CALLBACK');
    }), /Q_ABORTED_CALLBACK/);
    if (mode === 'create') db.rows.set(intent.path, { eventId: 'q', intentId: 'fixed-q', version: 7 });
    else db.rows.set(event.path, { owner: 'q', version: 7 });
    await assert.rejects(fixture.cleanup(), /ownership mismatch/);
    assert.equal(db.rows.get(mode === 'create' ? intent.path : event.path).version, 7);
  }
});

test('Q confirmed post-commit response loss retains ownership for exact cleanup', async () => {
  const db = new FixtureDb(), event = db.doc('events/fixed-q'), intent = db.doc('intents/fixed-q');
  const committed = new Map(), fixture = createFixtureSafety(db, [
    { doc: event, owns: value => value.owner === 'q' },
    { doc: intent, owns: value => value.eventId === 'q' && value.intentId === 'fixed-q' }
  ], committed);
  await fixture.preflight();
  await fixture.seedCreate(event, { owner: 'q' });
  const { wrapped, fault } = createTransactionBoundary(db, committed);
  fault.loseResponseOnce = true;
  await assert.rejects(wrapped.runTransaction(tx => {
    tx.create(intent, { eventId: 'q', intentId: 'fixed-q' });
    return 'CREATED';
  }), /Q_SYNTHETIC_POST_COMMIT_RESPONSE_LOSS/);
  assert.deepEqual(committed.get(intent.path), { eventId: 'q', intentId: 'fixed-q' });
  await fixture.cleanup();
  assert.equal(db.rows.size, 0);
});
