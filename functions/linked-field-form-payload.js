'use strict';

const catalog = require('./linked-field-form-catalog.json');
for (const fields of Object.values(catalog.forms)) {
  for (const rule of Object.values(fields)) {
    // Current eight forms have only single named checkboxes; array-valued
    // checkbox groups need a new source/schema review, not a generic fallback.
    requireValue(rule.multiple === false);
    if (Array.isArray(rule.values)) Object.freeze(rule.values);
    Object.freeze(rule);
  }
  Object.freeze(fields);
}
Object.freeze(catalog.forms); Object.freeze(catalog);
const NUMBER = /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?(?![\s\S])/;
const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?![\s\S])/;
const TIME = /^([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{1,3})?)?(?![\s\S])/;
function requireValue(ok) { if (!ok) throw new Error('LINKED_FIELD_PAYLOAD_DENIED'); }
function ownValue(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  requireValue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value'));
  return descriptor.value;
}
function isDate(value) {
  const match = DATE.exec(value);
  if (!match) return false;
  const [, y, m, d] = match.map(Number), leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  return y >= 1 && m >= 1 && m <= 12 && d >= 1
    && d <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
}
function check(value, rule) {
  if (rule.values !== null) {
    requireValue(rule.values.includes(value));
    requireValue(!rule.required || value !== ''); return value;
  }
  requireValue(typeof value === 'string' && value.length <= 16384
    && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value));
  if (rule.maxLength !== null) requireValue(value.length <= Number(rule.maxLength));
  if (value === '') { requireValue(!rule.required); return value; }
  if (rule.kind === 'date') {
    requireValue(isDate(value));
    if (rule.min !== null) requireValue(value >= rule.min);
    if (rule.max !== null) requireValue(value <= rule.max);
  } else if (rule.kind === 'time') {
    const match = TIME.exec(value);
    requireValue(match !== null && Number(match[1]) <= 23 && Number(match[2]) <= 59
      && (match[3] === undefined || Number(match[3]) <= 59));
  } else if (rule.kind === 'number') {
    requireValue(NUMBER.test(value) && Number.isFinite(Number(value)));
    if (rule.min !== null) requireValue(Number(value) >= Number(rule.min));
    if (rule.max !== null) requireValue(Number(value) <= Number(rule.max));
  }
  return value;
}

// Unwired, source-derived CONTENT SHAPE only. These fields never establish
// project assignment, employee identity, attribution or safety completeness.
// Caller must use the bounded request contract and transaction-fresh authority.
// All current required flags are false: blank/partial forms are NOT certified
// complete by this function. Semantic requiredness remains a release gate.
function normalizeFieldFormPayload(formType, payload) {
  try {
    requireValue(typeof formType === 'string' && Object.hasOwn(catalog.forms, formType));
    requireValue(payload && typeof payload === 'object' && !Array.isArray(payload));
    requireValue([Object.prototype, null].includes(Object.getPrototypeOf(payload)));
    const keys = Reflect.ownKeys(payload), fields = catalog.forms[formType];
    requireValue(keys.length <= 256 && keys.every(key => typeof key === 'string' && Object.hasOwn(fields, key)));
    const result = {}; let bytes = 2 + Math.max(0, keys.length - 1);
    for (const key of keys.sort()) {
      const value = check(ownValue(payload, key), fields[key]);
      bytes += Buffer.byteLength(JSON.stringify(key), 'utf8') + 1 + Buffer.byteLength(JSON.stringify(value), 'utf8');
      requireValue(bytes <= 150000); result[key] = value;
    }
    for (const [key, rule] of Object.entries(fields)) if (rule.required) requireValue(Object.hasOwn(result, key));
    requireValue(Buffer.byteLength(JSON.stringify(result), 'utf8') <= 150000);
    return Object.freeze(result);
  } catch { throw new Error('LINKED_FIELD_PAYLOAD_DENIED'); }
}

module.exports = { normalizeFieldFormPayload };
