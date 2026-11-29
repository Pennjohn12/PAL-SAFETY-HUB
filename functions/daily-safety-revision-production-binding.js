'use strict';
const {createDailySafetyRevisionService}=require('./daily-safety-revision-service');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {createDailySafetyRevisionSignatureService}=require('./daily-safety-revision-signature-service');
const {createDailySafetyRevisionAssignmentService}=require('./daily-safety-revision-assignment-service');
// INACTIVE trusted-server composition only. No SDK imports, callable exports or
// default activation. The server must supply the reviewed classifier and exact
// SDK classes; injection itself does not attest their provenance.
function createDailySafetyRevisionProductionBinding(options){
  try{
    const keys=['db','authApi','now','readActivationMode','Timestamp','FieldValue','canUseLegacyFieldForm'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)throw Error();
    const values=Object.fromEntries(keys.map(k=>{
      const d=Object.getOwnPropertyDescriptor(options,k);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return [k,d.value];
    }));
    const {Timestamp,FieldValue,...ports}=values;
    const providers={...ports,...createLinkedFieldTimestampProviders({Timestamp,FieldValue})};
    const authoring=createDailySafetyRevisionService(providers);
    const {serverTimestamp,...readProviders}=providers;
    const signer=createDailySafetyRevisionSignoffReader(readProviders);
    // Selector-only internal method: browser-supplied context is not accepted.
    const signatures=createDailySafetyRevisionSignatureService(providers);
    const assignments=createDailySafetyRevisionAssignmentService(providers);
    return Object.freeze({...authoring,authorizeStoredSignerInTransaction:signer.authorizeStoredSignerInTransaction,...signatures,...assignments});
  }catch{throw Object.assign(Error('Daily safety revision is unavailable.'),{code:'permission-denied'});}
}
module.exports={createDailySafetyRevisionProductionBinding};
