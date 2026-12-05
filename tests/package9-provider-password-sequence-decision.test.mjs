import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source=fs.readFileSync(new URL(
  '../PAL_CONTROL/PACKAGE_9_PROVIDER_PASSWORD_SEQUENCE_DECISION.md',import.meta.url),'utf8');

test('decision compares both transports without claiming terminality',()=>{
  for(const text of ['A — pinned Firebase Admin SDK',
    'B — proposed direct REST transport with automatic retry disabled',
    'One network attempt','cannot satisfy a **terminal Auth-disabled deadline**',
    'must not be represented as proving terminality'])assert.ok(source.includes(text),text);
  assert.doesNotMatch(source,/guaranteed exactly-once|guarantees? provider-call quiescence|timeout proves/i);
});
test('recommended path makes application authorization the explicit hard boundary',()=>{
  for(const text of ['Choose **A — the pinned Firebase Admin SDK**',
    'application profile remains denied','authentication alone must grant no sensitive application access',
    'no **application-level** enable retry, re-disable loop, reset-link issue or profile activation',
    'Any Auth-only resource or endpoint'])assert.ok(source.includes(text),text);
});

test('setup sequence keeps password email verification MFA profile and roles separate',()=>{
  const ordered=['Controlled origin:','Application invitation:','Enable attempt:',
    'Password establishment:','Separate email verification:','Sign-in and reauthentication:',
    'SMS MFA enrollment:','Employee-profile activation:','Privileged roles stay separate:'];
  let cursor=-1;
  for(const text of ordered){const next=source.indexOf(text);assert.ok(next>cursor,text);cursor=next;}
  for(const text of ['Password-reset completion is not email-verification evidence',
    'exactly one phone factor','never grant Office/Admin by themselves'])assert.ok(source.includes(text),text);
});

test('document exposes the unavoidable product decision and grants no execution',()=>{
  for(const text of ['Accept application-boundary containment (recommended)',
    'Require strict Auth-disabled terminality',
    'Neither the standard SDK nor the proposed one-send REST design supplies that guarantee',
    'No code should wire the real enable provider until PAL records the choice',
    'No SDK initialization, credential, provider request, account, email, SMS, token, emulator, cloud, IAM, deployment or Production action occurred'])
    assert.ok(source.includes(text),text);
});

test('official references and pinned source basis are recorded',()=>{
  for(const text of ['firebase.google.com/docs/auth/admin/manage-users',
    'firebase.google.com/docs/auth/admin/email-action-links',
    'firebase.google.com/docs/auth/web/multi-factor',
    'projects.accounts/update','auth-api-request.js','api-request.js'])assert.ok(source.includes(text),text);
});
