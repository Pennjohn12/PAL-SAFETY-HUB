import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),content=require('../functions/privileged-factor-recovery-notification-content'),denied=e=>e?.code==='permission-denied';
const cases=[['ROTATION_COMPLETED','RECOVERY_CODE_ROTATED'],['RECOVERY_STARTED','RECOVERY_STARTED'],['RECOVERY_RESET_CONFIRMED','RECOVERY_RESET_CONFIRMED']];
test('fixed templates render generic subject and security copy without interpolation',()=>{for(const [eventType,templateId] of cases)for(const audience of ['subject','security','subject-security']){
  const row=content.renderPrivilegedFactorRecoveryNotificationContent({eventType,templateId,audience});assert.equal(row.templateId,templateId);assert.equal(row.audience,audience);
  assert.doesNotMatch(`${row.title} ${row.body}`,/https?:|www\.|@|[a-f0-9]{32,}|\d{6,}/i);}});
test('cross-template audience and arbitrary metadata fail closed',()=>{for(const value of [{eventType:'RECOVERY_STARTED',templateId:'RECOVERY_CODE_ROTATED',audience:'subject'},
  {eventType:'RECOVERY_STARTED',templateId:'CUSTOM',audience:'subject'},{eventType:'RECOVERY_STARTED',templateId:'RECOVERY_STARTED',audience:'other'},
  {eventType:'RECOVERY_STARTED',templateId:'RECOVERY_STARTED',audience:'subject',uid:'x'}])assert.throws(()=>content.renderPrivilegedFactorRecoveryNotificationContent(value),denied);});
test('only the three exact event-template cross-products are accepted',()=>{const eventTypes=['ROTATION_COMPLETED','RECOVERY_STARTED','RECOVERY_RESET_CONFIRMED','RECOVERY_CODE_ROTATED','UNKNOWN'],
  templates=['RECOVERY_CODE_ROTATED','RECOVERY_STARTED','RECOVERY_RESET_CONFIRMED'];for(const eventType of eventTypes)for(const templateId of templates)for(const audience of ['subject','security','subject-security']){
    const allowed=content.EXPECTED_TEMPLATE[eventType]===templateId;if(allowed)assert.doesNotThrow(()=>content.renderPrivilegedFactorRecoveryNotificationContent({eventType,templateId,audience}));
    else assert.throws(()=>content.renderPrivilegedFactorRecoveryNotificationContent({eventType,templateId,audience}),denied);}});
test('content contract is unwired and has no input interpolation transport or persistence',()=>{const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-notification-content.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-notification-content/);assert.doesNotMatch(source,/uid|eventId|operationId|createdAt|recipient|route|email|phone|address|token|proof|factorUid|reason|https?:|\.collection\(|onCall|onRequest|fetch\(|console\./i);});
