import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('Package 8 emulator boundary is exact demo Firestore-only and unwired', () => {
  const source = fs.readFileSync(new URL('./security-emulator/package8-employee-link-transactions.emulator.test.mjs', import.meta.url), 'utf8');
  const config = JSON.parse(fs.readFileSync(new URL('../firebase.package8.emulator.json', import.meta.url), 'utf8'));
  const index = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
  assert.equal(config.emulators.firestore.host, '127.0.0.1');
  assert.equal(config.emulators.firestore.port, 8086);
  assert.deepEqual(Object.keys(config.emulators).sort(), ['firestore', 'singleProjectMode', 'ui']);
  assert.match(source, /demo-pal-package8-employee-link-transactions/);
  assert.match(source, /reviewedHost = '127\.0\.0\.1:8086'/);
  assert.match(source, /createEmployeeLinkTransactionAdapter/);
  assert.match(source, /countMatches:[\s\S]*\.limit\(limit\)/);
  assert.match(source, /Promise\.allSettled/);
  assert.match(source, /employees\/\$\{ids\.duplicateEmployee\}[\s\S]*adapter\.finish\(approved\.operationId\)/);
  assert.match(source, /newHireIntakes\/\$\{ids\.duplicateIntake\}[\s\S]*adapter\.finish\(revoked\.operationId\)/);
  assert.match(source, /employeeIdentityAudit\/\$\{relink\.operationId\}[\s\S]*collision: true/);
  assert.match(source, /assertPending[\s\S]*assertComplete/);
  assert.match(source, /13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f/);
  assert.match(source, /f5ffce29d1ba5e72bed1db7e472bd7f7a264f95830093f2c6360e5922066f33d/);
  assert.equal(index.includes('employee-link-transaction-adapter'), false);
  assert.doesNotMatch(source, /pal-safety-hub-staging|pal-safety-hub-prod|initializeAuth|storage\(\)|functions\(\)/);
});
