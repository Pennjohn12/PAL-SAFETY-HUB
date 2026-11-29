'use strict';
const {createDailySafetySignoffRecoveryService}=require('./daily-safety-signoff-recovery-service');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const SERVICE_ACCOUNT='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
// INACTIVE candidate. No configured export, SDK initialization or activation.
function createDailySafetySignoffRecoveryCallableCandidate(options){
  const deny=()=>{throw Error('DAILY_RECOVERY_CALLABLE_CONFIGURATION_DENIED');};
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount','canUseLegacyFieldForm'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const v=Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return[k,d.value];})));
  if(['onCall','HttpsError','Timestamp','FieldValue','now','readActivationMode','canUseLegacyFieldForm'].some(k=>typeof v[k]!=='function')||v.serviceAccount!==SERVICE_ACCOUNT)return deny();
  const result={},settings=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:v.serviceAccount});
  for(const [route,method]of Object.entries({recoverMyDailySafetySignatureV1:'recoverMyDailySafetySignature',recoverMyDailySafetyCompletionV1:'recoverMyDailySafetyCompletion'})){
    result[route]=v.onCall(settings,async request=>{try{
      requireEmployeeLinkActivation(v.readActivationMode());
      const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
      const {readTimestamp}=createLinkedFieldTimestampProviders({Timestamp:v.Timestamp,FieldValue:v.FieldValue});
      const service=createDailySafetySignoffRecoveryService({db:v.db,authApi:v.authApi,now:v.now,readActivationMode:v.readActivationMode,readTimestamp,canUseLegacyFieldForm:v.canUseLegacyFieldForm});
      const receipt=await service[method](request);requireEmployeeLinkActivation(v.readActivationMode());return receipt;
    }catch(error){let code;try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value'))code=d.value;}catch{}
      const safe=safeCallableError({code});throw new v.HttpsError(safe.code,safe.message);}});
    if(typeof result[route]!=='function')return deny();
  }
  return Object.freeze(result);
}
module.exports={createDailySafetySignoffRecoveryCallableCandidate};
