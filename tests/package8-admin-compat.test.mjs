import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const source = fs.readFileSync(new URL('../functions-employee-link/firebase-admin-compat.js', import.meta.url), 'utf8');
const admin = require('../functions-employee-link/firebase-admin-compat.js');

test('Package 8 dedicated facade preserves the initialized-app guard across Admin generations', () => {
  assert.ok(Array.isArray(admin.apps));
  assert.equal(typeof admin.initializeApp, 'function');
  assert.equal(typeof admin.firestore, 'function');
  assert.equal(typeof admin.auth, 'function');
  assert.equal(typeof admin.storage, 'function');
  assert.match(source, /typeof admin\.getApps === 'function'/);
  assert.doesNotMatch(source, /process\.env|credential|applicationDefault/);
});
