import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
const require = createRequire(import.meta.url);
const { normalizeLinkedFieldRequest: normalize } = require('../functions/linked-field-request-contract');
const { createLinkedFieldAuthorization } = require('../functions/linked-field-authorization');
const { createEndpointHandlers } = require('../functions-employee-link/endpoint-handlers');
const { normalizeFieldFormPayload } = require('../functions/linked-field-form-payload');
const forms = ['harness-checklist', 'scissor-lift-inspection', 'scaffold-checklist', 'incident-report',
  'decon-setup-checklist', 'ppe-inspection-checklist', 'respirator-checklist', 'demolition-safety-checklist'];
const body = () => ({ projectId: 'project-A', formType: 'harness-checklist',
  boundedFormPayload: { inspection: 'synthetic', checked: true },
  correlationId: 'correlation-123', idempotencyKey: 'idempotency-123' });
// Test-only payload identity normalizer. Not a reviewed production form schema.
const payload = (_form, value) => value;
const digest = '0123456789abcdef0123456789abcdef';
function facts(request) {
  return { request: { projectId: request.projectId, formKey: request.formType, action: 'employee-field-form-create' },
    project: { id: request.projectId, active: true, memberUids: [request.actorUid], foremanUids: [] },
    identityFacts: {
      auth: { uid: request.actorUid, email: 'synthetic@example.invalid', emailVerified: true, disabled: false },
      profile: { uid: request.actorUid, email: 'synthetic@example.invalid', accountState: 'active', disabled: false },
      link: { authUid: request.actorUid, authEmailCanonical: 'synthetic@example.invalid', employeeId: 'employee-A',
        intakeId: 'intake-A', state: 'active', version: 3, authSnapshotHash: digest, employeeSnapshotHash: digest },
      employee: { id: 'employee-A', snapshotHash: digest, matchCount: 1, intakeMatchCount: 1 },
      uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 3 } };
}
const denied = { allowed: false, code: 'LINKED_FIELD_REQUEST_DENIED' };
test('malformed Unicode object keys deny before normalization or fingerprinting on both payload sides', () => {
  for (const key of ['\ud800', '\udfff', 'prefix\ud800suffix', 'prefix\udfffsuffix']) {
    const b = body(); let calls = 0;
    b.boundedFormPayload = { [key]: 'synthetic' };
    assert.deepEqual(normalize(b, 'actor-A', () => { calls++; return {}; }), denied);
    assert.equal(calls, 0);
    assert.deepEqual(normalize(body(), 'actor-A', () => ({ nested: { [key]: true } })), denied);
  }
  const valid = body(); valid.boundedFormPayload = { 'é': { '😀': 'synthetic' } };
  assert.equal(normalize(valid, 'actor-A', payload).allowed, true);
  for (const value of ['\ud800', '\udfff']) {
    valid.boundedFormPayload = { validKey: value };
    assert.deepEqual(normalize(valid, 'actor-A', payload), denied);
  }
});
test('all eight supported form envelopes produce detached frozen bounded requests and stable digests', () => {
  for (const formType of forms) {
    const input = body(); input.formType = formType;
    const result = normalize(input, 'actor-A', payload);
    assert.equal(result.allowed, true); assert.match(result.requestFingerprint, /^[0-9a-f]{64}$/);
    assert.equal(result.request.actorUid, 'actor-A'); assert.equal(result.request.formType, formType);
    assert.ok(Object.isFrozen(result)); assert.ok(Object.isFrozen(result.request));
    assert.ok(Object.isFrozen(result.request.boundedFormPayload));
    input.boundedFormPayload.inspection = 'changed';
    assert.equal(result.request.boundedFormPayload.inspection, 'synthetic');
  }
  const a = body(), b = body(); b.boundedFormPayload = { checked: true, inspection: 'synthetic' };
  assert.equal(normalize(a, 'actor-A', payload).requestFingerprint, normalize(b, 'actor-A', payload).requestFingerprint);
});
test('fingerprint binds actor and every normalized request dimension, with no browser authority fields', () => {
  const baseline = normalize(body(), 'actor-A', payload).requestFingerprint;
  for (const key of ['projectId', 'formType', 'boundedFormPayload', 'correlationId', 'idempotencyKey']) {
    const input = body();
    input[key] = { projectId: 'project-B', formType: 'incident-report', boundedFormPayload: { checked: false },
      correlationId: 'correlation-456', idempotencyKey: 'idempotency-456' }[key];
    assert.notEqual(normalize(input, 'actor-A', payload).requestFingerprint, baseline, key);
  }
  assert.notEqual(normalize(body(), 'actor-B', payload).requestFingerprint, baseline);
  for (const key of ['actorUid', 'employeeId', 'role', 'allowed', 'linkVersion', 'projectName', 'jobNumber', 'audit']) {
    const input = body(); input[key] = 'attacker'; assert.deepEqual(normalize(input, 'actor-A', payload), denied, key);
  }
});
test('missing/unknown identifiers, newline/traversal/whitespace and unavailable or throwing payload validators deny', () => {
  for (const key of Object.keys(body())) { const input = body(); delete input[key]; assert.deepEqual(normalize(input, 'actor-A', payload), denied); }
  for (const [key, values] of Object.entries({ projectId: ['../A', 'A\n', '', ' A', 'a'.repeat(129)],
    formType: ['daily-payroll', null], correlationId: ['short', 'correlation-123\n'], idempotencyKey: ['../not-valid', null] })) {
    for (const value of values) { const input = body(); input[key] = value; assert.deepEqual(normalize(input, 'actor-A', payload), denied); }
  }
  for (const actor of ['', null, 'actor-A\n', 'actor/A', ' actor-A', 'actor-A\u2028', 'actor-A\u2029']) assert.deepEqual(normalize(body(), actor, payload), denied);
  for (const suffix of ['\n', '\r', '\r\n', '\u2028', '\u2029', '\v']) {
    for (const key of ['projectId', 'correlationId', 'idempotencyKey']) {
      const b = body(); b[key] += suffix; assert.deepEqual(normalize(b, 'actor-A', payload), denied);
    }
  }
  for (const validator of [undefined, null, {}, () => { throw new Error('secret email/token/path'); }, async () => ({})]) {
    assert.deepEqual(normalize(body(), 'actor-A', validator), denied);
  }
});
test('accessors, prototype/symbol/hidden fields and custom serialization reject without invocation', () => {
  let calls = 0;
  const input = body(); Object.defineProperty(input, 'projectId', { enumerable: true, get() { calls++; return 'project-A'; } });
  assert.deepEqual(normalize(input, 'actor-A', payload), denied); assert.equal(calls, 0);
  const values = [Object.assign(Object.create({ inherited: true }), body()), { ...body(), [Symbol('hidden')]: true }];
  const hidden = body(); Object.defineProperty(hidden, 'hidden', { value: true }); values.push(hidden);
  for (const value of values) assert.deepEqual(normalize(value, 'actor-A', payload), denied);
  const nested = body(); nested.boundedFormPayload = { toJSON() { calls++; return {}; } };
  assert.deepEqual(normalize(nested, 'actor-A', payload), denied); assert.equal(calls, 0);
  for (const key of ['__proto__', 'prototype', 'constructor']) {
    const b = body(); b.boundedFormPayload = JSON.parse(`{"${key}":true}`); assert.deepEqual(normalize(b, 'actor-A', payload), denied);
  }
});
test('payload depth, nodes, UTF8 bytes, strings, arrays, cycles and malformed output are bounded', () => {
  const cycle = {}; cycle.self = cycle;
  const sparse = []; sparse.length = 1;
  const accessor = []; Object.defineProperty(accessor, '0', { enumerable: true, get() { throw new Error('private'); } });
  let deep = {}; for (let i = 0; i < 10; i++) deep = { next: deep };
  const largeBytes = Object.fromEntries(Array.from({ length: 10 }, (_, i) => ['field'+i, 'é'.repeat(8000)]));
  const largeNodes = { rows: Array.from({ length: 256 }, () => Array(33).fill(true)) };
  for (const invalid of [cycle, deep, largeBytes, largeNodes, { x: sparse }, { x: accessor },
    { x: Array(257).fill('') }, { x: 'a'.repeat(16385) }, { x: '\ud800' }, { x: '\udfff' },
    { x: NaN }, { x: Infinity }, { x: undefined }, { x: 1n }, { x: new Date() },
    Object.fromEntries(Array.from({ length: 257 }, (_, i) => ['key'+i, true]))]) {
    const b = body(); b.boundedFormPayload = invalid; assert.deepEqual(normalize(b, 'actor-A', payload), denied);
    assert.deepEqual(normalize(body(), 'actor-A', () => invalid), denied);
  }
  assert.equal(normalize(body(), 'actor-A', () => ({ x: '😀', zero: -0 })).allowed, true);
  assert.equal(Object.is(normalize(body(), 'actor-A', () => ({ zero: -0 })).request.boundedFormPayload.zero, -0), false);
});
test('byte budget is checked incrementally before later payload properties or the normalizer are visited', () => {
  let reads = 0, validations = 0;
  const oversized = Object.fromEntries(Array.from({ length: 10 }, (_, i) => ['a'+i, 'é'.repeat(8000)]));
  const later = new Proxy({}, { ownKeys() { reads++; throw new Error('later private field'); } });
  oversized.z = later;
  const b = body(); b.boundedFormPayload = oversized;
  assert.deepEqual(normalize(b, 'actor-A', () => { validations++; return {}; }), denied);
  assert.equal(reads, 0); assert.equal(validations, 0);
  // Object-key serialization and escaping count as bytes, not only string values.
  const escaped = {}; for (let i = 0; i < 200; i++) escaped[String(i)] = '\n'.repeat(400);
  b.boundedFormPayload = escaped; assert.deepEqual(normalize(b, 'actor-A', payload), denied);
});
test('exact transport boundaries pass and their immediate larger neighbors deny', () => {
  const exactBytes = Object.fromEntries(Array.from({ length: 10 }, (_, i) => ['k'+i, 'x'.repeat(i === 9 ? 5919 : 16000)]));
  assert.equal(Buffer.byteLength(JSON.stringify(exactBytes)), 150000);
  const b = body(); b.boundedFormPayload = exactBytes;
  assert.equal(normalize(b, 'actor-A', payload).allowed, true);
  exactBytes.k9 += 'x'; assert.deepEqual(normalize(b, 'actor-A', payload), denied);
  const exactNodes = Object.fromEntries(Array.from({ length: 32 }, (_, i) => ['n'+i, Array(i === 31 ? 223 : 256).fill(0)]));
  b.boundedFormPayload = exactNodes; assert.equal(normalize(b, 'actor-A', payload).allowed, true);
  exactNodes.n31.push(0); assert.deepEqual(normalize(b, 'actor-A', payload), denied);
  let depth = 'text'; for (let i = 0; i < 8; i++) depth = { x: depth };
  b.boundedFormPayload = depth; assert.equal(normalize(b, 'actor-A', payload).allowed, true);
  b.boundedFormPayload = { x: depth }; assert.deepEqual(normalize(b, 'actor-A', payload), denied);
  b.boundedFormPayload = {}; b.projectId = 'p'.repeat(128); b.correlationId = 'c'.repeat(120); b.idempotencyKey = 'k'.repeat(12);
  assert.equal(normalize(b, 'u'.repeat(128), payload).allowed, true);
  b.idempotencyKey += 'k'.repeat(109); assert.deepEqual(normalize(b, 'actor-A', payload), denied);
});
test('validator receives a detached frozen copy, and cannot rewrite captured envelope dimensions', () => {
  const input = body();
  const normalized = normalize(input, 'actor-A', (type, data) => {
    assert.equal(type, 'harness-checklist'); assert.notEqual(data, input.boundedFormPayload);
    assert.ok(Object.isFrozen(data)); input.formType = 'incident-report'; input.projectId = 'project-B';
    return { normalized: data.inspection };
  });
  assert.equal(normalized.request.formType, 'harness-checklist'); assert.equal(normalized.request.projectId, 'project-A');
  assert.deepEqual(normalized.request.boundedFormPayload, { normalized: 'synthetic' });
});
test('authorization uses only server actor and exact normalized project/form for its mandatory reader', async () => {
  const reads = [];
  const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
    readTrustedFacts: async requested => { reads.push(requested); return facts(requested); } });
  for (const formType of forms) {
    const b = body(); b.formType = formType;
    const result = await authorize(b, 'actor-A'); assert.equal(result.allowed, true);
    assert.equal(result.binding.projectId, b.projectId); assert.equal(result.binding.formKey, formType);
    assert.equal(result.binding.authUid, 'actor-A'); assert.ok(Object.isFrozen(result.binding));
    assert.deepEqual(reads.at(-1), { actorUid: 'actor-A', projectId: b.projectId, formType });
    assert.ok(Object.isFrozen(reads.at(-1)));
  }
});
test('valid reader facts for a different project/form/actor/action cannot authorize request', async () => {
  const mutations = [f => { f.request.projectId = f.project.id = 'project-B'; },
    f => { f.request.formKey = 'incident-report'; }, f => { f.request.action = 'project-get'; f.request.formKey = null; },
    f => { f.identityFacts.auth.uid = f.identityFacts.profile.uid = f.identityFacts.link.authUid = 'actor-B'; f.project.memberUids = ['actor-B']; }];
  for (const mutate of mutations) {
    const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
      readTrustedFacts: async request => { const f = facts(request); mutate(f); return f; } });
    assert.deepEqual(await authorize(body(), 'actor-A'), { allowed: false, code: 'LINKED_FIELD_AUTHORIZATION_DENIED' });
  }
});
test('each call re-reads facts; revocation/duplicate/stale/disabled evidence supersedes prior authorization', async () => {
  for (const mutate of [f => { f.project.memberUids = []; }, f => { f.project.active = false; },
    f => { f.identityFacts.auth.disabled = true; }, f => { f.identityFacts.auth.emailVerified = false; },
    f => { f.identityFacts.profile.accountState = 'pending'; }, f => { f.identityFacts.link.state = 'revoked'; },
    f => { f.identityFacts.expectedVersion = 2; }, f => { f.identityFacts.employee.matchCount = 2; },
    f => { f.identityFacts.uniqueness.known = false; }]) {
    let changed = false, reads = 0;
    const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
      readTrustedFacts: async request => { reads++; const f = facts(request); if (changed) mutate(f); return f; } });
    assert.equal((await authorize(body(), 'actor-A')).allowed, true); changed = true;
    assert.equal((await authorize(body(), 'actor-A')).allowed, false); assert.equal(reads, 2);
  }
});
test('missing dependencies, invalid envelope, reader failure and malformed facts fail fixed without side effects', async () => {
  let reads = 0;
  const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
    readTrustedFacts: async () => { reads++; throw new Error('sensitive token/email/path'); } });
  assert.deepEqual(await authorize({}, 'actor-A'), { allowed: false, code: 'LINKED_FIELD_AUTHORIZATION_DENIED' });
  assert.equal(reads, 0); assert.equal((await authorize(body(), 'actor-A')).allowed, false); assert.equal(reads, 1);
  for (const dependencies of [undefined, {}, { normalizeFormPayload: payload }, { readTrustedFacts: facts }]) {
    assert.equal((await createLinkedFieldAuthorization(dependencies)(body(), 'actor-A')).allowed, false);
  }
  for (const value of [null, {}, { allowed: true }]) {
    assert.equal((await createLinkedFieldAuthorization({ normalizeFormPayload: payload,
      readTrustedFacts: async () => value })(body(), 'actor-A')).allowed, false);
  }
});
test('new modules stay unwired and cannot import SDK, invoke a writer or replace frozen deployment source', () => {
  for (const filename of ['functions/index.js', 'functions-employee-link/index.js']) {
    assert.doesNotMatch(fs.readFileSync(new URL('../'+filename, import.meta.url), 'utf8'),
      /linked-field-(?:request-contract|authorization)/);
  }
  for (const filename of ['linked-field-request-contract.js', 'linked-field-authorization.js']) {
    assert.doesNotMatch(fs.readFileSync(new URL('../functions/'+filename, import.meta.url), 'utf8'),
      /require\(['"](?:node:)?(?:firebase|https?|child_process)|fetch\(|\b(?:db|tx|transaction|store)\.(?:set|create|add|update|delete)\(|console\./);
  }
});
test('actual handler composition carries only newly derived request/binding to a test writer', async () => {
  let current = true; const writes = [];
  const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
    readTrustedFacts: async request => { const f = facts(request); if (!current) f.project.memberUids = []; return f; } });
  const handlers = createEndpointHandlers({ service: {},
    authorizeProject: request => authorize(request.data, request.auth?.uid),
    submitFieldForm: async (_request, decision) => {
      writes.push(decision); return { status: 'synthetic-only', correlationId: decision.request.correlationId };
    } });
  const b = body(); const result = await handlers.submitLinkedEmployeeFieldFormV2({ auth: { uid: 'actor-A' }, data: b });
  assert.equal(result.status, 'synthetic-only'); assert.equal(writes.length, 1);
  assert.equal(writes[0].binding.projectId, b.projectId); assert.equal(writes[0].binding.authUid, 'actor-A');
  assert.ok(Object.isFrozen(writes[0].request.boundedFormPayload));
  current = false;
  await assert.rejects(handlers.submitLinkedEmployeeFieldFormV2({ auth: { uid: 'actor-A' }, data: b }));
  assert.equal(writes.length, 1);
  // Spy only: production writer must reauthorize inside its transaction, not
  // rely on this earlier handler allow result across a later revocation.
});
test('actual handler never reaches writer on client authority injection, absent auth, or mismatched reader', async () => {
  let writes = 0;
  const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: payload,
    readTrustedFacts: async requested => { const f = facts(requested); f.request.projectId = f.project.id = 'project-B'; return f; } });
  const handlers = createEndpointHandlers({ service: {}, authorizeProject: request => authorize(request.data, request.auth?.uid),
    submitFieldForm: async () => { writes++; return {}; } });
  for (const request of [{ data: body() }, { auth: { uid: 'actor-A' }, data: { ...body(), allowed: true } },
    { auth: { uid: 'actor-A' }, data: body() }]) await assert.rejects(handlers.submitLinkedEmployeeFieldFormV2(request));
  assert.equal(writes, 0);
});
test('real form normalizer and authorizer compose through the actual handler without trusting display hints', async () => {
  const writes = [];
  const authorize = createLinkedFieldAuthorization({ normalizeFormPayload: normalizeFieldFormPayload, readTrustedFacts: async request => facts(request) });
  const handlers = createEndpointHandlers({ service: {}, authorizeProject: request => authorize(request.data, request.auth?.uid),
    submitFieldForm: async (_request, decision) => { writes.push(decision); return { status: 'test-spy-only' }; } });
  const b = body(); b.boundedFormPayload = { manufacturer_name: 'Synthetic', linked_project: 'not-authority-B',
    linked_job_number: 'not-authority-999', submitted_by: 'Unverified display label', h1: 'Yes' };
  // Select the real UI radio spelling instead of inventing an option value.
  const catalog = require('../functions/linked-field-form-catalog.json');
  b.boundedFormPayload.h1 = catalog.forms[b.formType].h1.values[0];
  await handlers.submitLinkedEmployeeFieldFormV2({ auth: { uid: 'actor-A' }, data: b });
  assert.equal(writes.length, 1); assert.equal(writes[0].binding.projectId, 'project-A');
  assert.equal(writes[0].binding.authUid, 'actor-A'); assert.equal(writes[0].binding.employeeId, 'employee-A');
  const fingerprint = writes[0].requestFingerprint;
  b.boundedFormPayload.manufacturer_name = 'Changed after authorization';
  assert.equal(writes[0].request.boundedFormPayload.manufacturer_name, 'Synthetic');
  assert.equal(writes[0].requestFingerprint, fingerprint);
  b.boundedFormPayload.h1 = 'not-a-real-option';
  await assert.rejects(handlers.submitLinkedEmployeeFieldFormV2({ auth: { uid: 'actor-A' }, data: b }));
  assert.equal(writes.length, 1);
});
