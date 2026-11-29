import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const root=new URL('../',import.meta.url);
const index=fs.readFileSync(new URL('functions/index.js',root),'utf8');
const projects=fs.readFileSync(new URL('projects.html',root),'utf8');
const plan=fs.readFileSync(new URL('PAL_CONTROL/PACKAGE_9_SMS_INTEGRATION_DECISION.md',root),'utf8');

test('decision inventory stays bound to the actual sender authorization payload and quota',()=>{
  assert.match(index,/const access = await assertOfficeAccess\(request\.auth\)/);
  assert.match(index,/\['new-hire-intake', 'orientation-only'\]\.includes\(feature\)/);
  assert.match(index,/async function reserveSmsMessage\(\)/);
  assert.match(index,/smsMonthlyLimit \|\| 1000/);
  assert.match(index,/provider: 'twilio', providerId: ''/);
  assert.match(index,/await releaseSmsMessage\(usage\.usageId\)/);
});

test('two current browser call sites have no durable request identity and candidate exports stay unwired',()=>{
  assert.equal((projects.match(/sendAppTextCallable\(\{/g)||[]).length,2);
  assert.doesNotMatch(projects,/clientRequestId|smsRequestId/);
  assert.doesNotMatch(index,/sms-send-callback-composition|sms-send-callback-reconciliation/);
});

test('plan fixes no-resend ambiguity legacy denial secret separation and disabled rollback',()=>{
  for(const phrase of [
    'never auto-resends','not exactly-once delivery','TWILIO_AUTH_TOKEN',
    'Existing rows','fail closed','no-default server mode','lifecycle scripts disabled',
    'never automatically resend an ambiguous SMS'
  ])assert.match(plan,new RegExp(phrase.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'i'));
  assert.match(plan,/twilio@6\.1\.2/);
  assert.match(plan,/sha512-jlZTCIo0sUhX9qoap2SDtHgVvYtz5VI\+G0bzxb\/BoqJxE7awxNoDsQJYaAToedZ3F3dD4ZS2\+kT8Bj4RKyImvQ==/);
});
