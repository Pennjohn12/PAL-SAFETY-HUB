import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Source/config regression only. No Hosting CLI, emulator, server or HTTP call.
// Firebase matches the initial URL before rewrites and applies matching rules
// in declaration order: https://firebase.google.com/docs/hosting/full-config#headers
const config = JSON.parse(fs.readFileSync(new URL('../firebase.json', import.meta.url), 'utf8'));
const expected = {
  'cache-control': 'no-store, max-age=0',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'geolocation=(), microphone=(), camera=(self), payment=()'
};

function headerMap(entry) {
  const map = {};
  for (const {key, value} of entry.headers) {
    const lower = key.toLowerCase();
    assert.equal(Object.hasOwn(map, lower), false, `Duplicate header: ${key}`);
    map[lower] = value;
  }
  return map;
}

function requireRootParity(value) {
  const definitions = value.hosting.headers;
  const roots = definitions.filter(entry => entry.source === '/');
  assert.equal(roots.length, 1, 'The bare root needs exactly one explicit rule');
  assert.equal(definitions.at(-1), roots[0], 'Root rule must follow broader rules');
  assert.deepEqual(Object.keys(roots[0]).sort(), ['headers', 'source']);
  assert.deepEqual(headerMap(roots[0]), expected);
  const html = definitions.filter(entry => entry.source === '**/*.@(html|js|json)');
  assert.equal(html.length, 1);
  assert.deepEqual(headerMap(html[0]), expected);
  return roots[0];
}

test('bare root explicitly has the same security/cache headers as HTML', () => {
  requireRootParity(config);
});

test('root-only coverage cannot silently widen or lose a protection', () => {
  for (const source of ['/**', '**', '/index.html']) {
    const changed = structuredClone(config);
    changed.hosting.headers.find(entry => entry.source === '/').source = source;
    assert.throws(() => requireRootParity(changed));
  }
  for (const key of Object.keys(expected)) {
    const changed = structuredClone(config);
    const root = changed.hosting.headers.find(entry => entry.source === '/');
    root.headers = root.headers.filter(header => header.key.toLowerCase() !== key);
    assert.throws(() => requireRootParity(changed));
  }
});

test('duplicate and later conflicting root headers are rejected', () => {
  const duplicate = structuredClone(config);
  duplicate.hosting.headers.at(-1).headers.push({key: 'CACHE-CONTROL', value: 'public'});
  assert.throws(() => requireRootParity(duplicate));
  const later = structuredClone(config);
  later.hosting.headers.push({source: '**', headers: [{key: 'Cache-Control', value: 'public'}]});
  assert.throws(() => requireRootParity(later));
});

test('existing asset caching and site-wide privacy headers remain intact', () => {
  for (const source of ['**/*.@(png|jpg|jpeg|gif|webp|ico)', 'media/**/*.mp4']) {
    const entries = config.hosting.headers.filter(entry => entry.source === source);
    assert.equal(entries.length, 1);
    assert.deepEqual(headerMap(entries[0]), {
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff'
    });
  }
  const all = config.hosting.headers.filter(entry => entry.source === '**');
  assert.equal(all.length, 1);
  assert.deepEqual(headerMap(all[0]), {'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer'});
});
