'use strict';
const {createSensitivePayrollReviewService}=require('./sensitive-payroll-review-service');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const ACCOUNT='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
const fail=()=>{throw Error('PAYROLL_CALLABLE_CONFIGURATION_DENIED');};
// INACTIVE: not registered by a configured entry. A future composition MUST
// supply Google's real onCall for token verification. Injected handlers are NOT
// authentication proof. No SDK init, new identity, grant or default activation.
function createSensitivePayrollReviewCallableCandidate(options){
  const keys=['onCall','HttpsError','db','authApi','now','readActivationMode','readProjectId','serviceAccount','serverTimestamp'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return[key,d.value];}));
  if(['onCall','HttpsError','now','readActivationMode','readProjectId','serverTimestamp'].some(k=>typeof v[k]!=='function')||v.serviceAccount!==ACCOUNT||!v.db||!v.authApi)return fail();
  const gate=()=>{
    if(v.readActivationMode()!=='enabled')throw Object.assign(Error(),{code:'failed-precondition'});
    if(v.readProjectId()!=='pal-safety-hub-staging')throw Object.assign(Error(),{code:'permission-denied'});
  };
  const caps=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:ACCOUNT});
  const handler=v.onCall(caps,async request=>{
    try{
      gate();const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
      const d=Object.getOwnPropertyDescriptor(request,'data');
      if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Object.assign(Error(),{code:'invalid-argument'});
      // Firebase transport metadata is not the service's strict auth/data
      // envelope; only verified top-level context may supply the actor.
      const service=createSensitivePayrollReviewService({db:v.db,authApi:v.authApi,now:v.now,readActivationMode:v.readActivationMode,serverTimestamp:v.serverTimestamp});
      const result=await service.readPayroll({auth:a.value,data:d.value});gate();return result;
    }catch(error){
      let code;try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value'))code=d.value;}catch{}
      const safe=safeCallableError({code});throw new v.HttpsError(safe.code,'Protected payroll is unavailable.');
    }
  });
  if(typeof handler!=='function')return fail();return Object.freeze({getSensitivePayrollReviewV1:handler});
}
module.exports={createSensitivePayrollReviewCallableCandidate};
