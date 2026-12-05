'use strict';
const {createDailySafetyRevisionService}=require('./daily-safety-revision-service');
const {createDailySafetyRevisionAssignmentService}=require('./daily-safety-revision-assignment-service');
const {createDailySafetyRevisionSignatureService}=require('./daily-safety-revision-signature-v2-service');
const {createDailySafetyRevisionCompletionService}=require('./daily-safety-revision-completion-service');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {createDailySafetySignoffViewService}=require('./daily-safety-signoff-view-service');
// INACTIVE trusted server composition. No SDK import, configured exports,
// activation, transport identity or browser-provided classifier. V1 signature
// source and receipts remain unchanged; completion requires request-bound V2.
function createDailySafetyCompletionProductionBinding(options){
  const deny=()=>{throw Error('DAILY_COMPLETION_BINDING_UNAVAILABLE');};
  try{
    const keys=['db','authApi','now','readActivationMode','Timestamp','FieldValue','canUseLegacyFieldForm'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
    const values=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [key,d.value];}));
    if(['now','readActivationMode','Timestamp','FieldValue','canUseLegacyFieldForm'].some(k=>typeof values[k]!=='function'))return deny();
    const {Timestamp,FieldValue,...ports}=values;
    const providers={...ports,...createLinkedFieldTimestampProviders({Timestamp,FieldValue})};
    const {serverTimestamp,...readProviders}=providers;
    return Object.freeze({...createDailySafetyRevisionService(providers),...createDailySafetyRevisionAssignmentService(providers),
      ...createDailySafetyRevisionSignatureService(providers),...createDailySafetyRevisionCompletionService(providers),
      ...createDailySafetySignoffViewService(readProviders)});
  }catch{return deny();}
}
module.exports={createDailySafetyCompletionProductionBinding};
