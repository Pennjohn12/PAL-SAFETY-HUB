'use strict';
const {createDailySafetyCompletionProductionBinding}=require('./daily-safety-completion-production-binding');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const SERVICE_ACCOUNT='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const ROUTES=Object.freeze({getDailySafetyRevisionBaseV1:'getBase',createDailySafetyRevisionV1:'createRevision',
  reconcileDailySafetyRevisionV1:'reconcile',assignDailySafetyRevisionAttendeeV1:'assignRevisionAttendee',
  reconcileDailySafetyRevisionAttendeeAssignmentV1:'reconcileRevisionAttendeeAssignment',
  signDailySafetyRevisionV2:'signRevision',reconcileDailySafetyRevisionSignatureV2:'reconcileRevisionSignature',
  finalizeDailySafetyRevisionV1:'finalizeRevision',reconcileDailySafetyRevisionCompletionV1:'reconcileRevisionCompletion',
  getMyDailySafetySignoffV1:'getMySignoff'});
const deny=()=>{throw Error('DAILY_COMPLETION_CALLABLE_CONFIGURATION_DENIED');};
// Inactive local candidate only. Real Firebase v2 onCall must establish auth;
// injected onCall is not JWT/HTTP acceptance. No configured entry imports this,
// and none of the ten routes are added to the existing 17-route source entry.
// Server-only classifier/SDK classes are trusted composition inputs, not body
// fields. No generic dispatch, automatic retry, assignment inference or cleanup.
function createDailySafetyCompletionCallableCandidate(options){
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount','canUseLegacyFieldForm'];
  let v;
  try{
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
    v=Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [key,d.value];})));
    if(['onCall','HttpsError','Timestamp','FieldValue','now','readActivationMode','canUseLegacyFieldForm'].some(k=>typeof v[k]!=='function')
      ||v.serviceAccount!==SERVICE_ACCOUNT||!v.db||typeof v.db!=='object'||!v.authApi||typeof v.authApi!=='object')return deny();
  }catch{return deny();}
  const callableOptions=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',
    minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:v.serviceAccount});
  const routes={};
  for(const [name,method] of Object.entries(ROUTES)){
    const handler=async request=>{
      try{
        const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
        if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
        requireEmployeeLinkActivation(v.readActivationMode());
        // Do not access request.data or construct backend services while disabled.
        const service=createDailySafetyCompletionProductionBinding({db:v.db,authApi:v.authApi,Timestamp:v.Timestamp,
          FieldValue:v.FieldValue,now:v.now,readActivationMode:v.readActivationMode,canUseLegacyFieldForm:v.canUseLegacyFieldForm});
        const result=await service[method](request);
        requireEmployeeLinkActivation(v.readActivationMode());
        return result;
      }catch(error){
        let code;
        try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
          if(d&&Object.hasOwn(d,'value')&&typeof d.value==='string')code=d.value;}catch{}
        const safe=safeCallableError({code});throw new v.HttpsError(safe.code,safe.message);
      }
    };
    try{routes[name]=v.onCall(callableOptions,handler);if(typeof routes[name]!=='function')return deny();}catch{return deny();}
  }
  return Object.freeze(routes);
}
module.exports={createDailySafetyCompletionCallableCandidate};
