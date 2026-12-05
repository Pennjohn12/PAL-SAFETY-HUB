'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const NOTIFICATION_SCHEMA='P9_RECOVERY_NOTIFICATION_V1';
const TEMPLATES=Object.freeze({ROTATION_COMPLETED:'RECOVERY_CODE_ROTATED',RECOVERY_STARTED:'RECOVERY_STARTED',
  RECOVERY_RESET_CONFIRMED:'RECOVERY_RESET_CONFIRMED'});
function deny(){const e=new Error('Privileged factor recovery notification denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function order(left,right){return left<right?-1:left>right?1:0;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value)||!Object.hasOwn(TEMPLATES,value.eventType))deny();
  const expected=value.eventType==='ROTATION_COMPLETED'
    ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
    :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);
}
function configuredRecipients(value){if(!Array.isArray(value)||value.length<1||value.length>8)deny();const seen=new Set();
  for(let index=0;index<value.length;index++){uid(value[index]);if(seen.has(value[index])||(index&&order(value[index-1],value[index])>=0))deny();seen.add(value[index]);}
  return Object.freeze([...value]);}
function recipients(value,subjectUid){const seen=new Set(value),all=new Set(value);all.add(subjectUid);return [...all].sort(order).map(recipientUid=>Object.freeze({recipientUid,
    audience:recipientUid===subjectUid?(seen.has(recipientUid)?'subject-security':'subject'):'security'}));}
function notificationId(eventId,recipientUid,audience,templateId){return crypto.createHash('sha256').update(JSON.stringify(
  [NOTIFICATION_SCHEMA,eventId,recipientUid,audience,templateId]),'utf8').digest('hex');}
function createPlan(value,securityRecipientUids){const event=canonicalEvent(value),templateId=TEMPLATES[event.eventType],
  targets=recipients(securityRecipientUids,event.subjectUid);return Object.freeze(targets.map(target=>
    Object.freeze({schemaVersion:NOTIFICATION_SCHEMA,notificationId:notificationId(event.eventId,target.recipientUid,target.audience,templateId),
      eventId:event.eventId,eventType:event.eventType,recipientUid:target.recipientUid,audience:target.audience,templateId,status:'pending',
      createdAt:event.createdAt})));
}
function validatePlan(value,event,securityRecipientUids){if(!Array.isArray(value))deny();const canonical=
  createPlan(event,securityRecipientUids);if(value.length!==canonical.length)deny();for(let index=0;index<canonical.length;index++){
    exact(value[index],Object.keys(canonical[index]));for(const key of Object.keys(canonical[index]))if(value[index][key]!==canonical[index][key])deny();}
  return Object.freeze(value.map(row=>Object.freeze({...row})));
}
function createPrivilegedFactorRecoveryNotificationPolicy(config){exact(config,['securityRecipientUids']);const fixed=
  configuredRecipients(config.securityRecipientUids);return Object.freeze({createPlan:event=>createPlan(event,fixed),
    validatePlan:(value,event)=>validatePlan(value,event,fixed)});}

module.exports={NOTIFICATION_SCHEMA,TEMPLATES,createPrivilegedFactorRecoveryNotificationPolicy};
