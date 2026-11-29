'use strict';
const {createOrdinaryFieldHistory}=require('./ordinary-field-history');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const ACCOUNT='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const fail=()=>{throw Error('ORDINARY_HISTORY_CONFIGURATION_DENIED');};
// LOCAL CANDIDATE ONLY. Actual Google onCall must verify token signatures.
function createOrdinaryFieldHistoryCallableCandidate(options){
  const keys=['onCall','HttpsError','db','authApi','now','readActivationMode','readProjectId','readCursorKey','serviceAccount','cursorSecret'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return[k,d.value];}));
  if(['onCall','HttpsError','now','readActivationMode','readProjectId','readCursorKey'].some(k=>typeof v[k]!=='function')
    ||v.serviceAccount!==ACCOUNT||!v.cursorSecret||typeof v.cursorSecret!=='object')return fail();
  const caps=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,
    serviceAccount:ACCOUNT,secrets:Object.freeze([v.cursorSecret])});
  const result={};
  for(const [name,method] of [['listOrdinaryFieldHistoryV1','list'],['getOrdinaryFieldRecordV1','get']]){
    result[name]=v.onCall(caps,async request=>{
      try{
        const d=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
        if(!d?.enumerable||!Object.hasOwn(d,'value')||!d.value)throw Object.assign(Error(),{code:'unauthenticated'});
        requireEmployeeLinkActivation(v.readActivationMode());
        if(v.readProjectId()!=='pal-safety-hub-staging')throw Object.assign(Error(),{code:'permission-denied'});
        // No body, Auth/store, key-provider or service access on disabled path.
        const service=createOrdinaryFieldHistory({db:v.db,authApi:v.authApi,now:v.now,readActivationMode:v.readActivationMode,
          readProjectId:v.readProjectId,readCursorKey:v.readCursorKey});
        return await service[method](request);
      }catch(error){
        let code;try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
          if(d&&Object.hasOwn(d,'value'))code=d.value;}catch{}
        const safe=safeCallableError({code});throw new v.HttpsError(safe.code,safe.message);
      }
    });
    if(typeof result[name]!=='function')return fail();
  }
  return Object.freeze(result);
}
module.exports={createOrdinaryFieldHistoryCallableCandidate};
