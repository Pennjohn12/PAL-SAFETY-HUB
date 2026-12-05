import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source=fs.readFileSync(new URL(
  '../PAL_CONTROL/PACKAGE_9_READINESS_CHECKPOINT.md',import.meta.url),'utf8');

test('checkpoint separates local proof from live readiness',()=>{
  for(const text of ['not ready for a live endpoint','What is proven locally',
    'Remaining implementation work','Remaining provider and operational proof'])
    assert.ok(source.includes(text),text);
});

test('checkpoint records the durable receipt boundary and quiescence blockers',()=>{
  for(const text of ['Trustworthy durable creation-receipt source',
    'create-only receipt authority now persists',
    'A lookup must never be converted into that receipt',
    'crash before that write or an ambiguous provider result remains an unresolved orphan state',
    'exact enable request is terminal or can no longer arrive',
    'repeated `getUser` reads are not quiescence'])assert.ok(source.includes(text),text);
});

test('checkpoint preserves link verification MFA profile and role gates',()=>{
  for(const text of ['Setup-link lifecycle','Email-verification completion',
    'MFA/profile integration','profile stays denied Employee','role lifecycle'])
    assert.ok(source.includes(text),text);
});

test('checkpoint identifies reusable Package 9 components',()=>{
  for(const text of ['Reuse the existing provenance reservation',
    'email-setup claim/setup/fence policy','pure reconciliation policy and read-only adapter',
    'fresh-MFA completion and privileged role-lifecycle'])assert.ok(source.includes(text),text);
});

test('current checkpoint is one local fake-provider durable receipt authority',()=>{
  for(const text of ['durable creation-receipt authority','server-owned, create-only',
    'direct acknowledged create result','existing immutable creation-fence event ID',
    'getUser`/email lookup can never synthesize',
    'does not independently prove provider authenticity',
    'local and fake-provider-only'])assert.ok(source.includes(text),text);
});

test('checkpoint grants no execution or mutation authority',()=>{
  for(const text of ['no execution authorized','does not authorize an SDK import',
    'Auth account, endpoint, emulator, cloud, IAM, deployment, live data or Production'])
    assert.ok(source.includes(text),text);
});
