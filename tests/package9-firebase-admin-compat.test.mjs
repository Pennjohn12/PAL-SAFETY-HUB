import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const source=fs.readFileSync(new URL('../functions/firebase-admin-compat.js',import.meta.url),'utf8');
const admin=require('../functions/firebase-admin-compat.js');

test('Admin compatibility facade exposes stable Firestore/Auth/Storage surfaces without initialization',()=>{
  assert.equal(typeof admin.firestore,'function');
  assert.equal(typeof admin.firestore.FieldValue.serverTimestamp,'function');
  assert.equal(typeof admin.firestore.Timestamp.fromDate,'function');
  assert.equal(typeof admin.initializeApp,'function');
  assert.equal(typeof admin.auth,'function');
  assert.equal(typeof admin.storage,'function');
  assert.ok(Array.isArray(admin.apps));
});

test('Admin compatibility facade uses modular fallback only when legacy factories are absent',()=>{
  assert.match(source,/typeof admin\.firestore === 'function'/);
  assert.match(source,/firestoreApi\.getFirestore/);
  assert.match(source,/authApi\.getAuth/);
  assert.match(source,/storageApi\.getStorage/);
  assert.match(source,/admin\.getApps\(\)/);
  assert.doesNotMatch(source,/process\.env|credential|applicationDefault/);
});
