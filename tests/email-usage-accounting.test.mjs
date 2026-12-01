import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createEmailUsageAccounting } = require('../functions/email-usage-accounting');
const source = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
const MONTH = 'pal-2026-11';
const accepted = () => ({ data: { id: 'synthetic-provider-id' }, error: null });
const clone = value => value === undefined ? undefined : structuredClone(value);
class AppError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// In-memory optimistic transactions: overlapping reads really conflict and rerun
// the callback. No SDK, emulator, credentials, network or filesystem data ports.
class MemoryFirestore {
  docs = new Map();
  versions = new Map();
  nextId = 0;
  conflicts = 0;
  beforeCommit = null;
  afterCommit = null;
  value(path) { return clone(this.docs.get(path)); }
  put(path, value) {
    this.docs.set(path, clone(value));
    this.versions.set(path, (this.versions.get(path) || 0) + 1);
  }
  snapshot(path) {
    const value = this.value(path);
    return { exists: value !== undefined, id: path.split('/').at(-1), data: () => clone(value) };
  }
  collection(path) {
    const collection = {
      doc: id => this.ref(`${path}/${id || `synthetic-${++this.nextId}`}`),
      add: async value => { const ref = collection.doc(); this.put(ref.path, value); return ref; },
      get: async () => ({ docs: [...this.docs.keys()].filter(key =>
        key.startsWith(`${path}/`) && key.split('/').length === path.split('/').length + 1
      ).map(key => this.snapshot(key)) }),
      orderBy: () => collection, limit: () => collection
    };
    return collection;
  }
  ref(path) {
    return { path, collection: name => this.collection(`${path}/${name}`),
      get: async () => this.snapshot(path),
      set: async (value, options) => this.put(path, options?.merge ? { ...this.value(path), ...value } : value) };
  }
  async runTransaction(callback) {
    for (let attempt = 0; attempt < 20; attempt++) {
      const reads = new Map(), writes = [];
      const transaction = {
        get: async ref => {
          assert.equal(writes.length, 0, 'all reads precede writes');
          reads.set(ref.path, this.versions.get(ref.path) || 0);
          return this.snapshot(ref.path);
        },
        create: (ref, data) => writes.push({ path: ref.path, data, create: true }),
        set: (ref, data, options) => writes.push({ path: ref.path, data, merge: options?.merge }),
        update: (ref, data) => writes.push({ path: ref.path, data, merge: true, update: true })
      };
      const result = await callback(transaction);
      if ([...reads].some(([path, version]) => (this.versions.get(path) || 0) !== version)) {
        this.conflicts++;
        continue;
      }
      this.beforeCommit?.(writes);
      for (const write of writes) {
        if (write.create) assert.equal(this.docs.has(write.path), false);
        if (write.update) assert.equal(this.docs.has(write.path), true);
      }
      for (const write of writes) {
        this.put(write.path, write.merge ? { ...this.value(write.path), ...write.data } : write.data);
      }
      this.afterCommit?.(writes);
      return result;
    }
    throw Error('synthetic transaction contention');
  }
}

function fixture({ limit = 3000, sent = 0, reserved = 0 } = {}) {
  const db = new MemoryFirestore();
  db.put('integrationSettings/pal', { emailMonthlyLimit: limit });
  db.put(`usage/${MONTH}`, { emailSent: sent, emailReserved: reserved, smsSent: 17 });
  const accounting = createEmailUsageAccounting({ db, serverTimestamp: () => 'synthetic-server-time',
    makeError: (code, message) => new AppError(code, message) });
  const send = (recipientCount, dispatch = async () => accepted(), usageId = MONTH) =>
    accounting.send({ recipientCount, dispatch, usageId });
  return { db, accounting, send, usage: () => db.value(`usage/${MONTH}`),
    receipts: () => [...db.docs].filter(([path]) => path.includes('/emailReservations/')).map(([, row]) => row) };
}

test('2990 + two concurrent batches of 10 admits exactly one provider call', async () => {
  const f = fixture({ sent: 2990 });
  let finish, started;
  const held = new Promise(resolve => { finish = resolve; });
  const dispatched = new Promise(resolve => { started = resolve; });
  let sends = 0;
  const dispatch = async () => { sends++; started(); await held; return accepted(); };
  const all = Promise.allSettled([f.send(10, dispatch), f.send(10, dispatch)]);
  await dispatched;
  assert.equal(f.usage().emailSent, 2990);
  assert.equal(f.usage().emailReserved, 10);
  finish();
  const results = await all;
  assert.equal(sends, 1);
  assert.equal(results.filter(row => row.status === 'fulfilled').length, 1);
  assert.equal(results.find(row => row.status === 'rejected').reason.code, 'resource-exhausted');
  assert.equal(f.usage().emailSent, 3000);
  assert.equal(f.usage().emailReserved, 0);
  assert.ok(f.db.conflicts > 0);
});

test('concurrent allowed sends count recipients once and preserve unrelated usage', async () => {
  const f = fixture({ sent: 20 });
  await Promise.all([f.send(7), f.send(11), f.send(2)]);
  assert.equal(f.usage().emailSent, 40);
  assert.equal(f.usage().emailReserved, 0);
  assert.equal(f.usage().smsSent, 17);
  assert.equal(f.receipts().length, 3);
  assert.ok(f.receipts().every(row => row.state === 'accepted'));
});

test('explicit provider rejection releases only its own reservation and sanitizes errors', async () => {
  const f = fixture({ limit: 10, sent: 3, reserved: 2 });
  await assert.rejects(f.send(5, async () => ({ data: null,
    error: { name: 'validation_error', message: 'private provider response' } })), error =>
    error.code === 'failed-precondition' && !error.message.includes('private'));
  assert.equal(f.usage().emailSent, 3);
  assert.equal(f.usage().emailReserved, 2);
  assert.equal(f.receipts()[0].state, 'rejected');
  await f.send(5);
  assert.equal(f.usage().emailSent, 8);
  assert.equal(f.usage().emailReserved, 2);
});

for (const [name, dispatch] of [
  ['lost response', async () => { throw Error('private transport detail'); }],
  ['SDK transport error', async () => ({ data: null, error: { name: 'application_error' } })],
  ['server error', async () => ({ data: null, error: { name: 'internal_server_error' } })],
  ['unrecognized error', async () => ({ data: null, error: { name: 'new_provider_error' } })],
  ['missing receipt', async () => ({ data: {}, error: null })],
  ['conflicting receipt', async () => ({ data: { id: 'accepted-id' }, error: { name: 'validation_error' } })]
]) test(`${name} keeps allowance reserved and never retries`, async () => {
  const f = fixture({ limit: 1 });
  let calls = 0;
  await assert.rejects(f.send(1, async () => { calls++; return dispatch(); }), /outcome is uncertain/);
  assert.equal(calls, 1);
  assert.equal(f.usage().emailSent, 0);
  assert.equal(f.usage().emailReserved, 1);
  assert.equal(f.receipts()[0].state, 'uncertain');
  await assert.rejects(f.send(1, async () => { calls++; return accepted(); }), { code: 'resource-exhausted' });
  assert.equal(calls, 1);
});

for (const lostAck of [false, true]) test(`reservation failure, committed=${lostAck}, cannot dispatch`, async () => {
  const f = fixture();
  f.db[lostAck ? 'afterCommit' : 'beforeCommit'] = writes => {
    if (writes.some(write => write.create)) throw Error('synthetic database failure');
  };
  let calls = 0;
  await assert.rejects(f.send(3, async () => { calls++; return accepted(); }), error =>
    error.code === 'internal' && /No send was attempted/.test(error.message)
    && !error.message.includes('synthetic database failure'));
  assert.equal(calls, 0);
  assert.equal(f.usage().emailSent, 0);
  assert.equal(f.usage().emailReserved, lostAck ? 3 : 0);
});

for (const lostAck of [false, true]) test(`accepted send with settlement failure, committed=${lostAck}, is not refunded or resent`, async () => {
  const f = fixture();
  f.db[lostAck ? 'afterCommit' : 'beforeCommit'] = writes => {
    if (writes.some(write => write.data.state === 'accepted')) throw Error('synthetic settlement failure');
  };
  let calls = 0;
  await assert.rejects(f.send(3, async () => { calls++; return accepted(); }), /accepted.*Do not resend/);
  assert.equal(calls, 1);
  assert.equal(f.usage().emailSent + f.usage().emailReserved, 3);
  assert.equal(f.usage().emailSent, lostAck ? 3 : 0);
});

test('reservation remains charged to its original month when the provider returns after rollover', async () => {
  const f = fixture();
  await f.send(3, async () => { await f.send(2, undefined, 'pal-2026-12'); return accepted(); });
  assert.equal(f.usage().emailSent, 3);
  assert.equal(f.db.value('usage/pal-2026-12').emailSent, 2);
  assert.equal(f.db.value('usage/pal-2026-12').emailReserved, 0);
});

test('existing configured limit and default 3000 remain effective', async () => {
  const configured = fixture({ limit: 4 });
  await assert.rejects(configured.send(5), { code: 'resource-exhausted' });
  const fallback = fixture({ limit: undefined, sent: 2999 });
  fallback.db.put('integrationSettings/pal', {});
  await fallback.send(1);
  await assert.rejects(fallback.send(1), { code: 'resource-exhausted' });
});

test('invalid counts and corrupt usage cannot dispatch or change the counters', async () => {
  for (const recipientCount of [0, -1, 26, 1.5, '1', NaN]) {
    const f = fixture();
    await assert.rejects(f.send(recipientCount), { code: 'invalid-argument' });
    assert.equal(f.receipts().length, 0);
  }
  for (const sent of [-1, '2', NaN, Number.MAX_SAFE_INTEGER]) {
    const f = fixture({ sent });
    let calls = 0;
    await assert.rejects(f.send(1, async () => { calls++; return accepted(); }), { code: 'failed-precondition' });
    assert.equal(calls, 0);
  }
});

function section(start, end) {
  const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a);
  return source.slice(a, b);
}

function routes(f, { provider = async () => accepted(), authorize = true } = {}) {
  const calls = [], registrations = [], failures = [], audits = [];
  const recipients = Array.from({ length: 10 }, (_, i) => `synthetic-${i}@example.invalid`);
  f.db.put('integrationSettings/pal', { ...f.db.value('integrationSettings/pal'),
    certWatchRecipients: recipients, ownerAlertRecipients: recipients });
  const c = vm.createContext({
    exports: {}, emailUsageAccounting: f.accounting, db: f.db, process: { env: {} },
    Resend: class { constructor() { this.emails = { send: async data => { calls.push(data); return provider(); } }; } },
    resendApiKey: { value: () => 'synthetic' }, HttpsError: AppError,
    admin: { firestore: { FieldValue: { serverTimestamp: () => 'synthetic-server-time' } } },
    onCall: (options, handler) => { registrations.push(options); return handler; },
    onSchedule: (options, handler) => { registrations.push(options); return handler; },
    assertOfficeAccess: async () => {
      if (!authorize) throw new AppError('permission-denied', 'Denied');
      return { email: 'synthetic-office@example.invalid' };
    },
    normalizeRecipients: list => [...new Set(list)], currentUsageId: () => MONTH,
    localDateInTimeZone: () => '2026-11-30',
    buildScheduledCertWatch: () => ({ text: 'synthetic report', expiredCount: 0, soonCount: 0 }),
    getIntegrationHealthData: async () => ({ usageId: MONTH, recentFailures: [],
      services: [{ key: 'email', used: 2990, limit: 3000, percent: 99, state: 'warning' }] }),
    recordIntegrationFailure: async row => failures.push(row), logEmailEvent: async row => audits.push(row),
    cleanText: value => String(value || ''), console: { error: () => {}, warn: () => {} }
  });
  vm.runInContext(section('exports.sendAppEmail =', 'exports.getIntegrationHealth =') + '\n'
    + section('exports.sendWeeklyCertWatch =', 'function validWorkDate'), c);
  return { c, calls, registrations, failures, audits, manual: () => c.exports.sendAppEmail({
    auth: { uid: 'synthetic-office' }, data: { to: recipients, subject: 'Synthetic', text: 'Synthetic message' }
  }) };
}

test('actual manual, weekly and owner-alert handlers share one atomic remaining allowance', async () => {
  const f = fixture({ sent: 2990 }), x = routes(f);
  await Promise.allSettled([x.manual(), x.c.exports.sendWeeklyCertWatch({}), x.c.exports.monitorIntegrationHealth({})]);
  assert.equal(x.calls.length, 1);
  assert.equal(x.calls[0].to.length, 10);
  assert.equal(f.usage().emailSent, 3000);
  assert.equal(f.usage().emailReserved, 0);
  assert.equal(x.registrations.filter(row => row.retryCount === 0).length, 2);
});

for (const route of ['manual', 'sendWeeklyCertWatch', 'monitorIntegrationHealth']) {
  test(`actual ${route} success preserves response/logging and counts once`, async () => {
    const f = fixture(), x = routes(f);
    const result = route === 'manual' ? await x.manual() : await x.c.exports[route]({});
    assert.equal(x.calls.length, 1);
    assert.equal(f.usage().emailSent, 10);
    assert.equal(f.usage().emailReserved, 0);
    assert.equal((await f.db.collection('integrationEmailLogs').get()).docs.length, 1);
    if (route === 'manual') {
      assert.equal(result.ok, true);
      assert.equal(result.recipientCount, 10);
      assert.equal(result.usageId, MONTH);
    }
  });
}

test('actual manual handler preserves office authorization before reserving or dispatching', async () => {
  const f = fixture(), x = routes(f, { authorize: false });
  await assert.rejects(x.manual(), { code: 'permission-denied' });
  assert.equal(x.calls.length, 0);
  assert.equal(f.receipts().length, 0);
});

test('actual manual provider rejection records failure without a sent log or used allowance', async () => {
  const f = fixture(), x = routes(f, { provider: async () => ({ data: null,
    error: { name: 'rate_limit_exceeded', message: 'private provider detail' } }) });
  await assert.rejects(x.manual(), { code: 'failed-precondition' });
  assert.equal(x.calls.length, 1);
  assert.equal(f.usage().emailSent, 0);
  assert.equal(f.usage().emailReserved, 0);
  assert.equal(x.failures.length, 1);
  assert.equal(JSON.stringify(x.failures).includes('private provider detail'), false);
  assert.equal((await f.db.collection('integrationEmailLogs').get()).docs.length, 0);
});

test('actual scheduled ambiguous outcome stays reserved and its duplicate event cannot resend', async () => {
  const f = fixture(), x = routes(f, { provider: async () => ({ data: null,
    error: { name: 'application_error', message: 'synthetic lost response' } }) });
  await assert.rejects(x.c.exports.sendWeeklyCertWatch({}), /outcome is uncertain/);
  await x.c.exports.sendWeeklyCertWatch({});
  assert.equal(x.calls.length, 1);
  assert.equal(f.usage().emailSent, 0);
  assert.equal(f.usage().emailReserved, 10);
  assert.equal(f.receipts()[0].state, 'uncertain');
  assert.equal((await f.db.collection('integrationEmailLogs').get()).docs.length, 0);
});

test('actual integration health includes pending allowance without reporting it as accepted sends', async () => {
  const f = fixture({ limit: 10, sent: 7, reserved: 3 }), x = routes(f);
  vm.runInContext(section('async function getIntegrationHealthData()', 'function localDateInTimeZone'), x.c);
  const health = await x.c.getIntegrationHealthData();
  assert.equal(health.services[0].used, 10);
  assert.equal(health.services[0].state, 'limit');
  assert.equal(f.usage().emailSent, 7);
});
