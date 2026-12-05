import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL(
  '../PAL_CONTROL/PACKAGE_9_EMAIL_SETUP_EXPIRY_RECONCILIATION_DESIGN.md',
  import.meta.url),'utf8');

test('reconciliation design binds one exact operation and existing durable closure',()=>{
  for(const required of ['one exact 64-hex `operationId`','version-3 disabled-origin',
    'deterministic operation claim','`activation-outcome-unknown`',
    'deterministic outcome and outcome-audit paths','one fresh Auth snapshot by exact UID',
    'Re-read the same durable closure'])assert.match(source,new RegExp(required.replace(
      /[.*+?^${}()|[\]\\]/g,'\\$&')));
});

test('version-one expiry is separate and version-two uses the exact bounded deadline',()=>{
  for(const required of ['setup remains version 1','activation-fence audit to be absent',
    'no attempt/outcome path may be derived','Only for a valid version-2 closure',
    'min(setup.expiresAt, activationStartedAt + 300)'])assert.ok(source.includes(required),
    required);
});

test('state matrix separates disabled quarantine from enabled ambiguity',()=>{
  for(const required of ['no outcome, exact disabled Auth','deterministic quarantine',
    'no outcome, exact enabled Auth','provider-state ambiguous','Do not synthesize acknowledgement',
    'Complete quarantine outcome, Auth enabled','separately authorized reconciliation'])
    assert.ok(source.includes(required),required);
});

test('design does not claim timers or reads solve the in-flight provider race',()=>{
  for(const required of ['timer, lease expiry or repeated reads alone must not claim',
    'Manual-first reconciliation','Durably serialized provider execution',
    'manual-first reconciliation with one authorized Admin using fresh phone MFA',
    'A durably serialized provider executor and a two-operator re-disable model remain unselected',
    'Human approval itself is not quiescence evidence'])
    assert.ok(source.includes(required),required);
});

test('quiescence and late-enable handling remain explicit unresolved requirements',()=>{
  for(const required of ['No adequate quiescence signal is implemented today',
    'authoritative evidence that the exact enable request is terminal',
    'absence of a log entry','If a late enable is detected after a re-disable attempt',
    'Do not automatically loop re-disable','confirmed limited setup window that expires'])
    assert.ok(source.includes(required),required);
});

test('read-only adapter boundary is exact named unwired and cross-service limited',()=>{
  for(const required of ['accepts only one exact operation ID','separate trusted server context',
    'Before any receipt, operation or target read',
    'fence-audit slot only to prove absence initially and transaction-fresh',
    'never derives an attempt ID or any outcome path',
    're-reads the complete version-appropriate durable closure inside one read-only transaction',
    'Auth reads and Firestore transaction are still cross-service observations',
    'does not establish provider quiescence'])assert.ok(source.includes(required),required);
});

test('ambiguity and future audit remain fail closed and data minimized',()=>{
  for(const required of ['cannot become an acknowledged enable receipt',
    'Enable must never be retried','create-only','no invitation secret, password, token, link',
    'ambiguity stops and returns to operator review'])assert.ok(source.includes(required),required);
  for(const forbidden of ['automatic adoption','retry enable for safety','timer guarantees disabled',
    'activate the profile automatically'])assert.equal(source.includes(forbidden),false,forbidden);
});

test('document is design-only and retains explicit implementation approval gate',()=>{
  assert.match(source,/pure unwired classification policy and focused tests only/i);
  assert.match(source,/no worker, timer, SDK, provider call, endpoint or cloud action is implemented/i);
  assert.match(source,/may not wire live activation until/i);
  assert.match(source,/separate Staging approval/i);
});
