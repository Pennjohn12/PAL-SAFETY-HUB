'use strict';
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const deny=()=>{throw Object.assign(Error('Daily safety signoff view is unavailable.'),{code:'permission-denied'});};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [key,d.value];}));
}
function own(value,key){const d=value&&typeof value==='object'?Object.getOwnPropertyDescriptor(value,key):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
// Inactive own-signer view, not project history, completion proof or a grant.
// Caller supplies ONLY selector IDs. Existing authoritative reader validates the
// original/revision/assignment and current account/project/link in this SAME
// transaction. No original signatures, audit receipts or peer grants escape.
function createDailySafetySignoffViewService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.db?.runTransaction!=='function')return deny();
  const reader=createDailySafetyRevisionSignoffReader(v),gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  return Object.freeze({getMySignoff:async request=>{try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const s=exact(own(request,'data'),['projectId','revisionId','slotId']);
    if(typeof s.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(s.projectId)
      ||typeof s.revisionId!=='string'||!/^r_[a-f0-9]{64}(?![\s\S])/.test(s.revisionId)
      ||typeof s.slotId!=='string'||!/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/.test(s.slotId))return deny();
    Object.freeze(s);
    const result=await v.db.runTransaction(async tx=>{
      gate();const permission=await reader.authorizeStoredSignerInTransaction(tx,bound.auth,s);gate();
      if(!permission.allowed){if(permission.status!=='held-unresolved-signer')return deny();return Object.freeze({status:'held-unresolved-signer'});}
      if(permission.actorUid!==bound.auth.uid||permission.projectId!==s.projectId||permission.slotId!==s.slotId)return deny();
      const context=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,s);gate();
      if(context.plan.revisionFingerprint!==permission.revisionFingerprint)return deny();
      const current=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,s);gate();
      const finalPermission=await reader.authorizeStoredSignerInTransaction(tx,bound.auth,s);gate();
      if(!same(current,context)||!same(finalPermission,permission))return deny();
      // The reader normalized and deeply froze this detached unsigned document.
      // Its signoff policy rejects all old signature content before this point.
      return Object.freeze({status:'ready-for-signoff',projectId:s.projectId,revisionId:s.revisionId,slotId:s.slotId,
        revisionFingerprint:permission.revisionFingerprint,formKey:context.revision.formKey,documentData:context.revision.documentData});
    },{maxAttempts:3});
    // Recheck the bound account after provider settlement before releasing data.
    gate();await bound.authApi.getUser(bound.auth.uid);gate();return result;
  }catch{return deny();}}});
}
module.exports={createDailySafetySignoffViewService};
