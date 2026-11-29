'use strict';

const { createHash } = require('node:crypto');
const FORMS = new Set(['harness-checklist', 'scissor-lift-inspection', 'scaffold-checklist',
  'incident-report', 'decon-setup-checklist', 'ppe-inspection-checklist',
  'respirator-checklist', 'demolition-safety-checklist']);
const ID = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID = /^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const KEY = /^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const VERSION = 'linked-field-request-v1';
const MAX_BYTES = 150000;
const INVALID_UNICODE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

function requireValue(ok) { if (!ok) throw new Error('LINKED_FIELD_REQUEST_DENIED'); }
function plain(value) {
  requireValue(value && typeof value === 'object' && !Array.isArray(value));
  const prototype = Object.getPrototypeOf(value);
  requireValue(prototype === Object.prototype || prototype === null);
  const keys = Reflect.ownKeys(value);
  requireValue(keys.length <= 256 && keys.every(key => typeof key === 'string'
    && key.length > 0 && key.length <= 128 && !INVALID_UNICODE.test(key)
    && !['__proto__', 'constructor', 'prototype'].includes(key)
    && Object.getOwnPropertyDescriptor(value, key)?.enumerable === true
    && Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value')));
  return keys;
}
function exact(value, expected) {
  const keys = plain(value);
  requireValue(keys.length === expected.length && expected.every(key => keys.includes(key)));
}
function string(value, pattern) {
  requireValue(typeof value === 'string' && !/[\r\n]/.test(value) && pattern.test(value));
  return value;
}

// Bounded JSON copy is a transport constraint, not a form-specific validator.
// No accessors, custom serialization, prototype fields, sparse arrays or cycles.
function spend(budget, bytes) {
  budget.bytes += bytes;
  requireValue(budget.bytes <= MAX_BYTES);
}
function copyJson(value, depth = 0, seen = new Set(), budget = { nodes: 0, bytes: 0 }) {
  requireValue(depth <= 8 && ++budget.nodes <= 8192);
  if (value === null || typeof value === 'boolean') {
    spend(budget, value === null || value === true ? 4 : 5); return value;
  }
  if (typeof value === 'number') {
    requireValue(Number.isFinite(value)); spend(budget, JSON.stringify(value).length); return value === 0 ? 0 : value;
  }
  if (typeof value === 'string') {
    requireValue(value.length <= 16384 && !INVALID_UNICODE.test(value));
    spend(budget, Buffer.byteLength(JSON.stringify(value), 'utf8'));
    return value;
  }
  requireValue(typeof value === 'object' && value !== null && !seen.has(value));
  seen.add(value);
  let result;
  if (Array.isArray(value)) {
    requireValue(Object.getPrototypeOf(value) === Array.prototype && value.length <= 256
      && Reflect.ownKeys(value).length === value.length + 1);
    spend(budget, 2 + Math.max(0, value.length - 1));
    result = Array.from({ length: value.length }, (_, index) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      requireValue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value'));
      return copyJson(descriptor.value, depth + 1, seen, budget);
    });
  } else {
    result = {};
    const keys = plain(value).sort();
    spend(budget, 2 + Math.max(0, keys.length - 1));
    for (const key of keys) {
      spend(budget, Buffer.byteLength(JSON.stringify(key), 'utf8') + 1);
      result[key] = copyJson(Object.getOwnPropertyDescriptor(value, key).value, depth + 1, seen, budget);
    }
  }
  seen.delete(value);
  return Object.freeze(result);
}
function boundedPayload(value) {
  plain(value);
  const copy = copyJson(value);
  requireValue(Buffer.byteLength(JSON.stringify(copy), 'utf8') <= MAX_BYTES);
  return copy;
}

// Unwired. The mandatory synchronous dependency must be an independently
// reviewed per-form payload normalizer. No generic payload acceptance fallback.
function normalizeLinkedFieldRequest(body, serverActorUid, normalizeFormPayload) {
  try {
    exact(body, ['projectId', 'formType', 'boundedFormPayload', 'correlationId', 'idempotencyKey']);
    const actorUid = string(serverActorUid, UID);
    const projectId = string(body.projectId, ID);
    const formType = body.formType;
    requireValue(typeof formType === 'string' && FORMS.has(formType));
    const correlationId = string(body.correlationId, KEY);
    const idempotencyKey = string(body.idempotencyKey, KEY);
    const input = boundedPayload(body.boundedFormPayload);
    requireValue(typeof normalizeFormPayload === 'function');
    const payload = boundedPayload(normalizeFormPayload(formType, input));
    const request = Object.freeze({ policyVersion: VERSION, actorUid, projectId,
      formType, boundedFormPayload: payload, correlationId, idempotencyKey });
    const requestFingerprint = createHash('sha256').update(JSON.stringify(request), 'utf8').digest('hex');
    return Object.freeze({ allowed: true, code: 'LINKED_FIELD_REQUEST_VALID', request, requestFingerprint });
  } catch {
    return Object.freeze({ allowed: false, code: 'LINKED_FIELD_REQUEST_DENIED' });
  }
}

module.exports = { normalizeLinkedFieldRequest };
