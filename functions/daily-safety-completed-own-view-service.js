'use strict';
const {createDailySafetySignoffRecoveryService}=require('./daily-safety-signoff-recovery-service');
const {createDailySafetySignoffViewService}=require('./daily-safety-signoff-view-service');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const deny=()=>{throw Object.assign(Error('Completed daily safety view is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
// Intersection of existing own-operation completion proof and current own-view
// authorization. No history listing, new identity authority or write capability.
function createDailySafetyCompletedOwnViewService(options){
  const v=Object.freeze(exact(options,['db','authApi','now','readActivationMode','readTimestamp','canUseLegacyFieldForm']));
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  return Object.freeze({getMyCompletedDailySafetyRevision:async request=>{try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const data=Object.freeze(exact(own(request,'data'),['projectId','revisionId','slotId','expectedRevisionFingerprint','correlationId','idempotencyKey']));
    if(data.slotId!=='supervisor')return deny();
    const {slotId,...locator}=data,selector={projectId:data.projectId,revisionId:data.revisionId,slotId};
    const current=async()=>{gate();await bound.authApi.getUser(bound.auth.uid);gate();};
    await current();
    const result=await v.db.runTransaction(async outer=>{
      await current();
      const tx=Object.freeze({get:async ref=>{gate();const row=await outer.get(ref);gate();return row;}});
      const db=Object.freeze({doc:p=>{gate();return v.db.doc(p);},collection:p=>{gate();return v.db.collection(p);},
        runTransaction:async(fn,settings)=>{gate();if(settings?.maxAttempts!==3||Reflect.ownKeys(settings).length!==1)return deny();
          const out=await fn(tx);gate();return out;}});
      const ports={...v,db,authApi:bound.authApi};
      const recovery=createDailySafetySignoffRecoveryService(ports),viewService=createDailySafetySignoffViewService(ports);
      const completion=exact(await recovery.recoverMyDailySafetyCompletion({auth:bound.auth,data:locator}),['status','completionId','revisionId','correlationId']);
      await current();
      if(completion.status!=='revision-completed'||completion.revisionId!==data.revisionId||completion.correlationId!==data.correlationId)return deny();
      const view=exact(await viewService.getMySignoff({auth:bound.auth,data:selector}),['status','projectId','revisionId','slotId','revisionFingerprint','formKey','documentData']);
      await current();
      if(view.status!=='ready-for-signoff'||view.projectId!==data.projectId||view.revisionId!==data.revisionId||view.slotId!==slotId||view.revisionFingerprint!==data.expectedRevisionFingerprint)return deny();
      return Object.freeze({status:'completed-own-revision',projectId:view.projectId,revisionId:view.revisionId,revisionFingerprint:view.revisionFingerprint,
        slotId,formKey:view.formKey,documentData:view.documentData,completion:Object.freeze(completion)});
    },{maxAttempts:3});await current();return result;
  }catch{return deny();}}});
}
module.exports={createDailySafetyCompletedOwnViewService};
