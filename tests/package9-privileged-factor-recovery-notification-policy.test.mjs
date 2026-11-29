import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),
  policy=require('../functions/privileged-factor-recovery-notification-policy');
const now=2_600_000_000,operationId='c'.repeat(64),denied=e=>e?.code==='permission-denied';
const sourceEvents=[
  events.createPrivilegedFactorRecoverySecurityEvent({eventType:'ROTATION_COMPLETED',subjectUid:'target',generation:3,createdAt:now}),
  events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId,subjectUid:'target',action:'emergency-recovery',createdAt:now+1}),
  events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_RESET_CONFIRMED',operationId,subjectUid:'target',action:'emergency-recovery',createdAt:now+2})
];
test('every immutable event produces deterministic bounded opaque-recipient notifications',()=>{
  const planner=policy.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:['admin-a','admin-b']});
  for(const event of sourceEvents){const rows=planner.createPlan(event);assert.equal(rows.length,3);assert.deepEqual(rows.map(row=>row.recipientUid),
      ['admin-a','admin-b','target']);assert.deepEqual(rows.map(row=>row.audience),['security','security','subject']);
    assert.ok(rows.every(row=>row.eventId===event.eventId&&row.eventType===event.eventType&&row.status==='pending'&&row.createdAt===event.createdAt));
    assert.equal(new Set(rows.map(row=>row.notificationId)).size,3);assert.ok(rows.every(row=>/^[a-f0-9]{64}$/.test(row.notificationId)));
    assert.deepEqual(planner.validatePlan(rows,event),rows);}
});
test('a subject who is also a security recipient receives one combined-audience notification',()=>{
  const planner=policy.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:['admin-a','target']}),rows=planner.createPlan(sourceEvents[1]);
  assert.equal(rows.length,2);assert.deepEqual(rows.map(row=>[row.recipientUid,row.audience]),
    [['admin-a','security'],['target','subject-security']]);
});
test('recipient configuration event mutation and notification mutation fail closed',()=>{
  for(const securityRecipientUids of [[],['admin-b','admin-a'],['admin-a','admin-a'],['bad uid'],Array.from({length:9},(_,i)=>`admin-${i}`)])
    assert.throws(()=>policy.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids}),denied);
  assert.throws(()=>policy.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:['admin-a'],extra:true}),denied);
  const planner=policy.createPrivilegedFactorRecoveryNotificationPolicy({securityRecipientUids:['admin-a']});
  assert.throws(()=>planner.createPlan({...sourceEvents[0],status:'sent'}),denied);const rows=planner.createPlan(sourceEvents[2]);
  for(const mutate of [v=>v.notificationId='d'.repeat(64),v=>v.recipientUid='other',v=>v.templateId='CUSTOM',v=>v.status='sent',v=>v.extra=true]){
    const changed=rows.map(row=>({...row}));mutate(changed[0]);assert.throws(()=>planner.validatePlan(changed,sourceEvents[2]),denied);}
});
test('policy is local unwired and cannot contain contacts content delivery or persistence',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-notification-policy.js',import.meta.url),'utf8'),
    index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-notification-policy/);
  assert.doesNotMatch(source,/email|phone|address|channel|message|body|subjectLine|proofId|capability|recoveryCode|pepper|verifier|factorUid|token/);
  assert.doesNotMatch(source,/\.collection\(|\.doc\(|(?:tx|db|ref)\.(?:set|create|update|delete)\(|\.where\(|onCall|onRequest|fetch\(|https?:|console\.|logger\./i);
});
