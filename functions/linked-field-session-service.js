'use strict';
const {canonicalEmail}=require('./employee-link-policy');
const {createIncidentReviewerProductionBinding}=require('./incident-reviewer-production-binding');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const deny=()=>{const e=Error('LINKED_FIELD_SESSION_DENIED');e.code='permission-denied';throw e;};
function own(object,key){
  if(!object||typeof object!=='object'||Array.isArray(object))return deny();
  const d=Object.getOwnPropertyDescriptor(object,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;
}
function exact(object,keys){
  if(!object||![Object.prototype,null].includes(Object.getPrototypeOf(object))||Reflect.ownKeys(object).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(key=>[key,own(object,key)]));
}
function epoch(v){if(!Number.isSafeInteger(v)||v<0)return deny();return v;}
function identity(auth){
  const {uid,token}=exact(auth,['uid','token']);if(typeof uid!=='string'||!UID.test(uid))return deny();
  const copy=Object.fromEntries(['email','email_verified','auth_time','iat','exp'].map(k=>[k,own(token,k)]));
  if(typeof copy.email!=='string'||copy.email.length>254||copy.email_verified!==true)return deny();
  canonicalEmail(copy.email);epoch(copy.auth_time);epoch(copy.iat);epoch(copy.exp);
  // Only the actual P9 second-factor evidence is forwarded for Admin changes.
  // Ordinary authorized history reads do not acquire a new MFA requirement.
  if(Object.hasOwn(token,'firebase')){
    const f=own(token,'firebase'),selected={};
    for(const key of ['sign_in_second_factor','second_factor_identifier'])if(Object.hasOwn(f,key)){
      const v=own(f,key);if(typeof v!=='string'||v.length>128)return deny();selected[key]=v;
    }
    copy.firebase=Object.freeze(selected);
  }
  return Object.freeze({uid,token:Object.freeze(copy)});
}
function checkCurrentSession(auth,user,now){
  const t=auth.token,clock=epoch(now());
  if(!user||own(user,'uid')!==auth.uid||own(user,'disabled')!==false||own(user,'emailVerified')!==true
    ||canonicalEmail(own(user,'email'))!==canonicalEmail(t.email))return deny();
  const after=own(user,'tokensValidAfterTime');if(typeof after!=='string')return deny();
  const milliseconds=Date.parse(after);if(!Number.isFinite(milliseconds)||milliseconds<0)return deny();
  if(t.auth_time<Math.floor(milliseconds/1000)||t.iat<t.auth_time||t.iat>clock+30||t.auth_time>clock+30
    ||t.exp<=clock||t.exp<=t.iat)return deny();
}
// Server-only shared session projection. Callers must enforce the activation
// gate before invoking this and must supply authenticated transport context,
// never browser data. Live Auth checks remain inside each transaction attempt.
function bindLinkedFieldSessionAuth(serverAuth,authApi,now){
  if(typeof authApi?.getUser!=='function'||typeof now!=='function')return deny();
  const auth=identity(serverAuth);
  return Object.freeze({auth,authApi:Object.freeze({getUser:async uid=>{
    const user=await authApi.getUser(uid);
    if(uid===auth.uid)checkCurrentSession(auth,user,now);
    return user;
  }})});
}
function safe(error){
  try{
    // Never access error getters or pass backend/provider text to a caller.
    const descriptor=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
    const code=descriptor&&Object.hasOwn(descriptor,'value')&&typeof descriptor.value==='string'?descriptor.value:undefined;
    const message=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'message'):null;
    const fixed=message&&Object.hasOwn(message,'value')&&[
      'LINKED_FIELD_READ_DENIED','INCIDENT_REVIEWER_ACCESS_DENIED','LINKED_FIELD_SESSION_DENIED'
    ].includes(message.value);
    const result=safeCallableError({code:fixed?'permission-denied':code});
    return Object.assign(Error(result.message),{code:result.code});
  }catch{return Object.assign(Error('Employee-link operation failed.'),{code:'internal'});}
}

// UNWIRED server-context boundary. The future transport MUST cryptographically
// verify the Firebase ID token before supplying request.auth. This module does
// not verify signatures and never accepts auth/UID/token in browser data.
// It adds current-session revocation/identity checks to the Auth reads already
// performed inside the actual transaction, not a cached pre-handler allow.
// No new callable, SDK initialization, configuration or activation is installed.
function createLinkedFieldSessionService(options){
  const v=exact(options,['db','authApi','Timestamp','FieldValue','now','readActivationMode']);
  if(typeof v.authApi?.getUser!=='function'||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return deny();
  async function invoke(kind,request){
    try{
      const a=Object.getOwnPropertyDescriptor(request??{},'auth');
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value){const e=Error();e.code='unauthenticated';throw e;}
      // Accepted existing fail-closed activation guard runs before body parsing
      // or any binding/Auth/store dependency. No default enabled mode.
      requireEmployeeLinkActivation(v.readActivationMode());
      const {auth,authApi}=bindLinkedFieldSessionAuth(a.value,v.authApi,v.now),keys=kind==='read'?['projectId','submissionId']:
        ['action','projectId','submissionId','reviewerUid','expectedVersion','correlationId','idempotencyKey'];
      const data=Object.freeze(exact(own(request,'data'),keys));
      const binding=createIncidentReviewerProductionBinding({db:v.db,authApi,Timestamp:v.Timestamp,FieldValue:v.FieldValue,now:v.now});
      return await(kind==='read'?binding.get(data,auth.uid):binding.execute(data,Object.freeze({auth})));
    }catch(error){throw safe(error);}
  }
  return Object.freeze({getRecord:request=>invoke('read',request),changeReviewer:request=>invoke('change',request)});
}
module.exports={createLinkedFieldSessionService,bindLinkedFieldSessionAuth};
