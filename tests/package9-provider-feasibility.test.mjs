import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const document=fs.readFileSync(new URL(
  '../PAL_CONTROL/PACKAGE_9_PROVIDER_FEASIBILITY.md',import.meta.url),'utf8');
const packageJson=JSON.parse(fs.readFileSync(new URL(
  '../functions-account-admin/package.json',import.meta.url),'utf8'));
const authSource=fs.readFileSync(new URL(
  '../functions-account-admin/node_modules/firebase-admin/lib/auth/auth-api-request.js',
  import.meta.url),'utf8');
const httpSource=fs.readFileSync(new URL(
  '../functions-account-admin/node_modules/firebase-admin/lib/utils/api-request.js',
  import.meta.url),'utf8');

test('checkpoint is pinned to the installed Admin SDK and Auth timeout',()=>{
  assert.equal(packageJson.dependencies['firebase-admin'],'12.7.0');
  assert.match(authSource,/const FIREBASE_AUTH_TIMEOUT = 25000;/);
  assert.ok(document.includes('`firebase-admin` `12.7.0`'));
});

test('installed SDK source establishes internal retry eligibility',()=>{
  for(const text of ['maxRetries: 4','statusCodes: [503]',
    "ioErrorCodes: ['ECONNRESET', 'ETIMEDOUT']"]){
    assert.ok(httpSource.includes(text),text);}
  assert.ok(document.includes('up to four retries'));
  assert.ok(document.includes('one application-level `updateUser` call is not necessarily one network attempt')
    ||document.includes('one call from `new-staff-admin-auth-provider-adapter.js`'));
});

test('checkpoint separates documented behavior from missing guarantees',()=>{
  for(const text of ['`USER_DISABLED`','do not promise exactly-once execution',
    'does not prove that an earlier in-flight request cannot still complete',
    'does not promise generation for a disabled user'])assert.ok(document.includes(text),text);
});

test('security decision preserves denied containment and no inferred acknowledgement',()=>{
  for(const text of ['keep the application profile denied','persist no inferred acknowledgement',
    'issue no second application request','do not establish provider-call quiescence',
    'Do not use a Firebase password-reset link as the first link'])
    assert.ok(document.includes(text),text);
});

test('next milestone is one application invitation lifecycle without provider execution',()=>{
  for(const text of ['application-owned invitation issue and consume lifecycle',
    'Store only an operation-bound deterministic claim plus the invitation hash',
    'constant-time hash comparison','fake-mailer acknowledgement',
    'does not prove Firebase email verification','must not call `updateUser`'])
    assert.ok(document.includes(text),text);
});

test('checkpoint grants no live action',()=>{
  for(const text of ['No SDK initialization, provider call, account, email, token, emulator, cloud or deployment action occurred',
    'Any no-retry transport would require its own credential'])assert.ok(document.includes(text),text);
});
