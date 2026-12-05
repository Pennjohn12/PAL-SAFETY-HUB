'use strict';
const {randomBytes}=require('node:crypto');
const {createIncidentReviewerStatusAccess}=require('./incident-reviewer-access');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const denied=()=>{throw Object.assign(Error('INCIDENT_REVIEWER_ACCESS_DENIED'),{code:'permission-denied'});};
function own(v,key){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,key):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return denied();return d.value;}
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return denied();
  return Object.freeze(Object.fromEntries(keys.map(k=>[k,own(v,k)])));
}
// UNWIRED: future transport must verify ID-token signatures first. This binds
// the current live session and actual fixed SDK timestamp/CSPRNG providers; no
// browser-supplied actor, audit ID, timestamp, role or parser can override them.
function createIncidentReviewerStatusSession(options){
  let v;try{
    v=exact(options,['db','authApi','Timestamp','FieldValue','now','readActivationMode']);
    if(typeof v.authApi?.getUser!=='function'||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return denied();
  }catch{return denied();}
  return Object.freeze({getStatus:async request=>{try{
    const descriptor=Object.getOwnPropertyDescriptor(request??{},'auth');
    if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value')||!descriptor.value)throw Object.assign(Error(),{code:'unauthenticated'});
    const auth=descriptor.value;
    requireEmployeeLinkActivation(v.readActivationMode());
    const bound=bindLinkedFieldSessionAuth(auth,v.authApi,v.now);
    const body=exact(own(request,'data'),['projectId','submissionId','reviewerUid','correlationId']);
    const times=createLinkedFieldTimestampProviders(v);
    const service=createIncidentReviewerStatusAccess({db:v.db,authApi:bound.authApi,now:v.now,...times,
      newAuditId:()=>randomBytes(32).toString('hex')});
    return await service.getStatus(body,Object.freeze({auth:bound.auth}));
  }catch(error){
    let code='permission-denied';
    try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
      if(d&&Object.hasOwn(d,'value')&&['unauthenticated','failed-precondition'].includes(d.value))code=d.value;}catch{}
    const safe=safeCallableError({code});throw Object.assign(Error(safe.message),{code:safe.code});
  }}});
}
module.exports={createIncidentReviewerStatusSession};
