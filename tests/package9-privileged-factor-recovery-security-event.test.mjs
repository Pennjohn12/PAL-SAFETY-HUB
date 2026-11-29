import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const event=require('../functions/privileged-factor-recovery-security-event');
const now=2_500_000_000,operationId='a'.repeat(64),denied=e=>e?.code==='permission-denied';
const cases=[
  {eventType:'ROTATION_COMPLETED',subjectUid:'admin-target',generation:2,createdAt:now},
  {eventType:'RECOVERY_STARTED',operationId,subjectUid:'admin-target',action:'lost-factor-recovery',createdAt:now},
  {eventType:'RECOVERY_RESET_CONFIRMED',operationId,subjectUid:'admin-target',action:'lost-factor-recovery',createdAt:now+1}
];
test('three exact immutable event schemas derive canonical secret-free IDs',()=>{
  const rows=cases.map(value=>event.createPrivilegedFactorRecoverySecurityEvent(value));
  assert.equal(new Set(rows.map(row=>row.eventId)).size,3);for(let i=0;i<rows.length;i++){
    assert.match(rows[i].eventId,/^[a-f0-9]{64}$/);assert.equal(rows[i].status,'pending');
    assert.deepEqual(event.validatePrivilegedFactorRecoverySecurityEvent(rows[i],cases[i]),rows[i]);}
  assert.equal(event.derivePrivilegedFactorRecoverySecurityEventId({generation:2,subjectUid:'admin-target',
    eventType:'ROTATION_COMPLETED'}),rows[0].eventId);
});
test('event cross-products mutations and caller authority fail closed',()=>{
  for(const source of cases){const row=event.createPrivilegedFactorRecoverySecurityEvent(source),mutations=[
    v=>v.eventId='b'.repeat(64),v=>v.status='sent',v=>v.createdAt++,v=>v.extra=true,v=>v.subjectUid='other'];
    for(const mutate of mutations){const changed={...row};mutate(changed);
      assert.throws(()=>event.validatePrivilegedFactorRecoverySecurityEvent(changed,source),denied);}}
  assert.throws(()=>event.createPrivilegedFactorRecoverySecurityEvent({...cases[1],proofId:'secret'}),denied);
});
test('event contract is unwired and contains no delivery mutation query or sensitive fields',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-security-event.js',import.meta.url),'utf8'),
    index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-security-event/);
  assert.doesNotMatch(source,/proofId|capability|recoveryCode|pepper|verifier|factorUid|email|phone|token|recipient|channel|payload|reason|\.delete\(|\.where\(|\.list|onCall|onRequest|console\.|logger\./i);
});
