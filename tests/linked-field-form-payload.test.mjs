import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { normalizeFieldFormPayload: normalize } = require('../functions/linked-field-form-payload');
const { normalizeLinkedFieldRequest } = require('../functions/linked-field-request-contract');
const catalog = require('../functions/linked-field-form-catalog.json');
const recorded = JSON.parse(fs.readFileSync(new URL('../functions/linked-field-form-inventory.json', import.meta.url)));
function example(rule) {
  if (rule.values !== null) return rule.values.find(value => value !== '') ?? '';
  if (rule.kind === 'date') return '2026-10-23';
  if (rule.kind === 'time') return '14:30';
  if (rule.kind === 'number') return rule.min ?? '1';
  return 'Synthetic';
}
function fixture(form) {
  return Object.fromEntries(Object.entries(catalog.forms[form]).map(([key, rule]) => [key, example(rule)]));
}
function deny(form, data) { assert.throws(() => normalize(form, data), { message: 'LINKED_FIELD_PAYLOAD_DENIED' }); }
test('source-derived catalog retains every named field and exact UI choice set across all eight forms', () => {
  assert.equal(Object.keys(catalog.forms).length, 8); assert.equal(catalog.sourceSha256, recorded.sourceSha256);
  for (const [form, fields] of Object.entries(catalog.forms)) {
    assert.deepEqual(Object.keys(fields).sort(), Object.keys(recorded.forms[form].fields).sort());
    for (const [name, rule] of Object.entries(fields)) {
      const controls = recorded.forms[form].fields[name]; assert.equal(rule.kind, controls[0].kind);
      assert.equal(rule.required, controls.some(control => control.required));
      if (['radio', 'checkbox'].includes(rule.kind)) assert.deepEqual(rule.values, controls.map(control => control.value || true));
      if (rule.kind === 'select') assert.deepEqual(rule.values, controls[0].options.map(option => option.value));
    }
  }
});
test('complete synthetic shape for all eight forms round-trips without trusted identity or project claims', () => {
  for (const form of Object.keys(catalog.forms)) {
    const input = fixture(form), result = normalize(form, input);
    assert.deepEqual(result, input); assert.notEqual(result, input); assert.ok(Object.isFrozen(result));
    const request = normalizeLinkedFieldRequest({ projectId: 'exact-project-A', formType: form, boundedFormPayload: input,
      correlationId: 'correlation-123', idempotencyKey: 'idempotency-123' }, 'server-actor-A', normalize);
    assert.equal(request.allowed, true); assert.equal(request.request.projectId, 'exact-project-A');
    assert.equal(request.request.actorUid, 'server-actor-A');
  }
});
test('unknown form/field, cross-form key and injected actor/role/project authority are rejected', () => {
  for (const form of ['unknown', 'harness-checklist\n', '__proto__', null]) deny(form, {});
  for (const form of Object.keys(catalog.forms)) {
    for (const name of ['actorUid', 'projectId', 'employeeId', 'role', 'allowed', 'linkVersion', '__proto__', 'constructor']) {
      const data = JSON.parse(`{"${name}":"injected"}`); deny(form, data);
    }
    const cross = Object.values(catalog.forms).flatMap(Object.keys).find(key => !Object.hasOwn(catalog.forms[form], key));
    if (cross) deny(form, { [cross]: 'injected' });
  }
});
test('every radio/select/checkbox enum rejects arbitrary strings and wrong scalar types', () => {
  for (const [form, fields] of Object.entries(catalog.forms)) {
    for (const [name, rule] of Object.entries(fields)) {
      if (rule.values === null) continue;
      for (const value of ['NOT_AN_OPTION', null, {}, 7, ['NOT_AN_OPTION']]) deny(form, { [name]: value });
      for (const value of rule.values) assert.equal(normalize(form, { [name]: value })[name], value);
    }
  }
});
test('actual single checkboxes accept only their exact scalar UI value, never invented group arrays', () => {
  let controls = 0;
  for (const [form, fields] of Object.entries(catalog.forms)) for (const [name, rule] of Object.entries(fields)) {
    if (rule.kind !== 'checkbox') continue;
    controls++; assert.equal(rule.multiple, false); assert.equal(rule.values.length, 1);
    assert.equal(normalize(form, { [name]: rule.values[0] })[name], rule.values[0]);
    for (const value of [[], [...rule.values], [rule.values[0], rule.values[0]], false, {}]) deny(form, { [name]: value });
  }
  assert.ok(controls > 0);
});
test('dates validate Gregorian leap rules, times and numeric inputs preserve valid browser strings', () => {
  let dates = 0, numbers = 0, times = 0;
  for (const [form, fields] of Object.entries(catalog.forms)) for (const [name, rule] of Object.entries(fields)) {
    if (rule.kind === 'date') {
      dates++; for (const date of ['2024-02-29', '2000-02-29', '2026-10-23', '']) assert.equal(normalize(form, { [name]: date })[name], date);
      for (const date of ['2026-02-29', '1900-02-29', '2026-04-31', '0000-01-01', '2026-13-01', '2026-01-00', '2026-10-23\n']) deny(form, { [name]: date });
    } else if (rule.kind === 'number') {
      numbers++; assert.equal(normalize(form, { [name]: example(rule) })[name], example(rule));
      for (const value of ['NaN', 'Infinity', '1e9999', ' 1', '1\n', 1, true]) deny(form, { [name]: value });
    } else if (rule.kind === 'time') {
      times++; for (const value of ['00:00', '23:59', '12:30:59.123', '']) assert.equal(normalize(form, { [name]: value })[name], value);
      for (const value of ['24:00', '12:60', '12:30:60', '12:30\n']) deny(form, { [name]: value });
    }
  }
  assert.ok(dates > 0); assert.ok(numbers > 0); assert.ok(times > 0);
});
test('accessors/prototypes/hidden/symbol fields and text/byte overflows fail with fixed output only', () => {
  let reads = 0; const name = 'manufacturer_name';
  const getter = {}; Object.defineProperty(getter, name, { enumerable: true, get() { reads++; throw new Error('secret'); } });
  deny('harness-checklist', getter); assert.equal(reads, 0);
  for (const value of [Object.create({ inherited: true }), { [Symbol('extra')]: true }, [], null]) deny('harness-checklist', value);
  const hidden = {}; Object.defineProperty(hidden, name, { value: 'synthetic' }); deny('harness-checklist', hidden);
  for (const value of ['x'.repeat(16385), '\ud800', '\udfff', {}, [], true]) deny('harness-checklist', { [name]: value });
  const fields = Object.entries(catalog.forms['incident-report']).filter(([, rule]) => rule.values === null && ['text', 'textarea'].includes(rule.kind));
  assert.ok(fields.length >= 10); const oversized = Object.fromEntries(fields.slice(0, 10).map(([key]) => [key, 'é'.repeat(8000)]));
  deny('incident-report', oversized);
});
test('blank/partial payloads are explicitly not a safety-completeness certification and source remains unwired', () => {
  for (const [form, fields] of Object.entries(catalog.forms)) {
    assert.ok(Object.values(fields).every(rule => rule.required === false));
    assert.deepEqual(normalize(form, {}), {});
    assert.ok(Object.isFrozen(fields)); for (const rule of Object.values(fields)) assert.ok(Object.isFrozen(rule));
  }
  for (const name of ['functions/index.js', 'functions-employee-link/index.js']) {
    assert.doesNotMatch(fs.readFileSync(new URL('../'+name, import.meta.url), 'utf8'), /linked-field-form-(?:catalog|payload)/);
  }
});
