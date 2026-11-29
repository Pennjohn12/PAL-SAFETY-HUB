'use strict';

const crypto=require('node:crypto');
const EVENT_SCHEMA='P9_RECOVERY_SECURITY_EVENT_V1';
const TYPES=Object.freeze(['ROTATION_COMPLETED','RECOVERY_STARTED','RECOVERY_RESET_CONFIRMED']);
function deny(){const e=new Error('Privileged factor recovery security event denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function oid(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function eventType(v){if(!TYPES.includes(v))deny();return v;}
function derivePrivilegedFactorRecoverySecurityEventId(input){
  if(input?.eventType==='ROTATION_COMPLETED'){exact(input,['eventType','subjectUid','generation']);uid(input.subjectUid);
    if(!Number.isSafeInteger(input.generation)||input.generation<1)deny();}
  else{exact(input,['eventType','operationId']);eventType(input.eventType);if(input.eventType==='ROTATION_COMPLETED')deny();oid(input.operationId);}
  const tuple=input.eventType==='ROTATION_COMPLETED'
    ?[EVENT_SCHEMA,input.eventType,input.subjectUid,input.generation]
    :[EVENT_SCHEMA,input.eventType,input.operationId];
  return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');
}
function createPrivilegedFactorRecoverySecurityEvent(input){
  eventType(input?.eventType);let event;
  if(input.eventType==='ROTATION_COMPLETED'){exact(input,['eventType','subjectUid','generation','createdAt']);uid(input.subjectUid);
    if(!Number.isSafeInteger(input.generation)||input.generation<1)deny();epoch(input.createdAt);const authority={eventType:input.eventType,
      subjectUid:input.subjectUid,generation:input.generation};event={schemaVersion:EVENT_SCHEMA,
      eventId:derivePrivilegedFactorRecoverySecurityEventId(authority),...authority,status:'pending',createdAt:input.createdAt};}
  else{exact(input,['eventType','operationId','subjectUid','action','createdAt']);oid(input.operationId);uid(input.subjectUid);
    if(!['lost-factor-recovery','emergency-recovery'].includes(input.action))deny();epoch(input.createdAt);
    const authority={eventType:input.eventType,operationId:input.operationId};event={schemaVersion:EVENT_SCHEMA,
      eventId:derivePrivilegedFactorRecoverySecurityEventId(authority),eventType:input.eventType,operationId:input.operationId,
      subjectUid:input.subjectUid,action:input.action,status:'pending',createdAt:input.createdAt};}
  return Object.freeze(event);
}
function validatePrivilegedFactorRecoverySecurityEvent(value,expected){const canonical=createPrivilegedFactorRecoverySecurityEvent(expected);
  exact(value,Object.keys(canonical));for(const key of Object.keys(canonical))if(value[key]!==canonical[key])deny();return Object.freeze({...value});}

module.exports={EVENT_SCHEMA,TYPES,derivePrivilegedFactorRecoverySecurityEventId,
  createPrivilegedFactorRecoverySecurityEvent,validatePrivilegedFactorRecoverySecurityEvent};
