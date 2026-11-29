'use strict';
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
// Shared LOCAL-CANDIDATE transport only. Routes/service factories are trusted
// server composition, never browser data; no configured entry imports this.
const SERVICE_ACCOUNT='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const configDenied=()=>{throw Error('LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED');};
function configuration(options){
  try{
    const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return configDenied();
    const values=Object.fromEntries(keys.map(key=>{
      const d=Object.getOwnPropertyDescriptor(options,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return configDenied();return [key,d.value];
    }));
    if(['onCall','HttpsError','Timestamp','FieldValue','now','readActivationMode'].some(k=>typeof values[k]!=='function')||
      values.serviceAccount!==SERVICE_ACCOUNT||!values.db||typeof values.db!=='object'||!values.authApi||typeof values.authApi!=='object')return configDenied();
    return Object.freeze(values);
  }catch{return configDenied();}
}
function mapped(error){
  try{
    const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
    return safeCallableError({code:d&&Object.hasOwn(d,'value')&&typeof d.value==='string'?d.value:'internal'});
  }catch{return safeCallableError({code:'internal'});}
}
// LOCAL CANDIDATE ONLY. Not imported by either active Functions entry point.
// A future reviewed codebase composition must supply Google's real v2 onCall:
// only that verified Firebase transport establishes the authenticated context.
// Injected test onCall/auth are models, not token/signature verification proof.
// This factory has no default identity, activation, SDK import or initialization.
function createLinkedFieldCallableTransport(options,routes,createService){
  const v=configuration(options),result={};
  const allowed=Object.freeze({getLinkedEmployeeFieldRecordV1:'getRecord',changeIncidentReviewerV1:'changeReviewer',
    listLinkedEmployeeFieldHistoryV1:'list',submitLinkedEmployeeFieldFormV2:'submit',getIncidentReviewerAssignmentStatusV1:'getStatus',
    reconcileLinkedEmployeeFieldSubmissionV1:'reconcile'});
  let selected;
  try{
    if(typeof createService!=='function'||!routes||![Object.prototype,null].includes(Object.getPrototypeOf(routes)))return configDenied();
    const names=Reflect.ownKeys(routes);if(names.length<1||names.length>5)return configDenied();
    selected=Object.freeze(Object.fromEntries(names.map(name=>{const d=Object.getOwnPropertyDescriptor(routes,name);
      if(typeof name!=='string'||!Object.hasOwn(allowed,name)||!d?.enumerable||!Object.hasOwn(d,'value')||d.value!==allowed[name])return configDenied();
      return [name,d.value];})));
  }catch{return configDenied();}
  const callableOptions=Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',
    minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:v.serviceAccount});
  try{
    for(const [name,method] of Object.entries(selected)){
      result[name]=v.onCall(callableOptions,async request=>{
        try{
          const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
          if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value){const e=Error();e.code='unauthenticated';throw e;}
          requireEmployeeLinkActivation(v.readActivationMode());
          // No body access or backend construction on the disabled path.
          // Actual session/transaction policies, not copied role/MFA decisions.
          const service=createService({db:v.db,authApi:v.authApi,Timestamp:v.Timestamp,
            FieldValue:v.FieldValue,now:v.now,readActivationMode:v.readActivationMode});
          return await service[method](request);
        }catch(error){const safe=mapped(error);throw new v.HttpsError(safe.code,safe.message);}
      });
      if(typeof result[name]!=='function')return configDenied();
    }
    return Object.freeze(result);
  }catch{return configDenied();}
}
module.exports={createLinkedFieldCallableTransport};
