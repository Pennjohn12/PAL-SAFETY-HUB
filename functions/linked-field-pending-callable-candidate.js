'use strict';
const {createLinkedFieldPendingSession}=require('./linked-field-pending-session');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const ROUTES=Object.freeze({prepareLinkedFieldPendingV1:'prepare',getLinkedFieldPendingV1:'get',listLinkedFieldPendingV1:'list'});
// Separate INACTIVE candidate: original transport allowlists/qualified51-file
// source remain untouched. No default SDK/account/project, activation or main.
function createLinkedFieldPendingCallableCandidate(options){
  const fail=()=>{throw Error('LINKED_FIELD_PENDING_CONFIGURATION_DENIED');};
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];})));
  if(['onCall','HttpsError','Timestamp','FieldValue','now','readActivationMode'].some(k=>typeof v[k]!=='function')||
    !v.db||typeof v.db!=='object'||!v.authApi||typeof v.authApi!=='object'||v.serviceAccount!=='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com')return fail();
  const caps=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:v.serviceAccount});
  const result={};
  for(const [name,method] of Object.entries(ROUTES)){
    result[name]=v.onCall(caps,async request=>{
      try{
        const a=Object.getOwnPropertyDescriptor(request??{},'auth');
        if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
        requireEmployeeLinkActivation(v.readActivationMode());
        return await createLinkedFieldPendingSession({db:v.db,authApi:v.authApi,Timestamp:v.Timestamp,
          FieldValue:v.FieldValue,now:v.now,readActivationMode:v.readActivationMode})[method](request);
      }catch(error){
        let code='permission-denied';
        try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
          if(d&&Object.hasOwn(d,'value')&&['unauthenticated','failed-precondition'].includes(d.value))code=d.value;}catch{}
        const safe=safeCallableError({code});throw new v.HttpsError(safe.code,safe.message);
      }
    });
    if(typeof result[name]!=='function')return fail();
  }
  return Object.freeze(result);
}
module.exports={createLinkedFieldPendingCallableCandidate};
