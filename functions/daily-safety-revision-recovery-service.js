'use strict';
const {createHash}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {createDailySafetyRevisionService}=require('./daily-safety-revision-service');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const VERSION='daily-safety-revision-v1',HEX=/^[a-f0-9]{64}(?![\s\S])/;
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety revision recovery is unavailable.'),{code:'permission-denied'});};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
// INACTIVE own-operation reader. Descriptors locate an authenticated actor's
// existing operation; they are never authority or a reconstructed changes body.
// No list, writes, signatures, arbitrary paths, default exports or auto retry.
function createDailySafetyRevisionRecoveryService(options){
  const v=Object.freeze(exact(options,['db','authApi','now','readActivationMode','readTimestamp','canUseLegacyFieldForm']));
  if(typeof v.db?.runTransaction!=='function'||typeof v.db?.doc!=='function')return deny();
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  return Object.freeze({recoverMyDailySafetyRevision:async request=>{try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const d=exact(own(request,'data'),['projectId','parentId','expectedParentFingerprint','correlationId','idempotencyKey']);
    const r=Object.freeze({projectId:scalar(d.projectId,ID),parentId:scalar(d.parentId,ID),
      expectedParentFingerprint:scalar(d.expectedParentFingerprint,HEX),correlationId:scalar(d.correlationId,KEY),idempotencyKey:scalar(d.idempotencyKey,KEY)});
    const operationId=hash([VERSION,'operation',bound.auth.uid,r.idempotencyKey]);
    const answer=await v.db.runTransaction(async nativeTx=>{
      // Reuse CURRENT authorizer inside this same transaction. getBase's nested
      // transaction callback runs on this read-only facade, not a second native
      // transaction. No mutation methods or timestamp creation are exposed.
      const tx=Object.freeze({get:ref=>nativeTx.get(ref)});
      // The shared reader's constructor requires a collection-shaped port;
      // this own-operation lane deliberately cannot perform a collection query.
      const db=Object.freeze({doc:p=>v.db.doc(p),collection:deny,runTransaction:fn=>fn(tx)});
      const readPorts={...v,db,authApi:bound.authApi};
      const author=createDailySafetyRevisionService({...readPorts,serverTimestamp:deny});
      const reader=createDailySafetyRevisionSignoffReader(readPorts);
      const baseRequest=Object.freeze({auth:bound.auth,data:Object.freeze({projectId:r.projectId,parentId:r.parentId})});
      gate();const base=await author.getBase(baseRequest);gate();
      if(base.parentFingerprint!==r.expectedParentFingerprint)return deny();
      const snapshot=await tx.get(db.doc('dailySafetyRevisionOperations/'+operationId));gate();
      if(!snapshot||snapshot.exists!==true||typeof snapshot.data!=='function')return deny();
      const op=exact(snapshot.data(),['schemaVersion','operationId','requestFingerprint','correlationId','result','createdAt']);
      if(op.schemaVersion!==VERSION||op.operationId!==operationId||op.correlationId!==r.correlationId)return deny();
      scalar(op.requestFingerprint,HEX);
      const receipt=exact(op.result,['status','revisionId','correlationId']);
      if(receipt.status!=='awaiting-fresh-signoff'||receipt.correlationId!==r.correlationId)return deny();
      scalar(receipt.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/);
      const selector=Object.freeze({projectId:r.projectId,revisionId:receipt.revisionId,slotId:'supervisor'});
      const context=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,selector);gate();
      if(context.revision.projectId!==r.projectId||context.revision.parentFingerprint!==r.expectedParentFingerprint||context.revision.formKey!==base.formKey)return deny();
      const revisionSnapshot=await tx.get(db.doc('projects/'+r.projectId+'/fieldForms/'+receipt.revisionId));gate();
      if(!revisionSnapshot||revisionSnapshot.exists!==true||typeof revisionSnapshot.data!=='function')return deny();
      const row=revisionSnapshot.data();
      if(own(row,'createdBy')!==bound.auth.uid||own(row,'operationId')!==operationId||own(row,'parentId')!==r.parentId||
        own(row,'requestFingerprint')!==op.requestFingerprint||own(row,'correlationId')!==r.correlationId)return deny();
      // The reader verifies exact operation/audit/revision association, shared
      // timestamps, original fingerprint and immutable unsigned signoff plan.
      // Recheck both current author authority and stored evidence before return.
      const current=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,selector);gate();
      const currentBase=await author.getBase(baseRequest);gate();
      if(JSON.stringify(current)!==JSON.stringify(context)||JSON.stringify(currentBase)!==JSON.stringify(base))return deny();
      return Object.freeze({...receipt});
    },{maxAttempts:3});
    gate();await bound.authApi.getUser(bound.auth.uid);gate();return answer;
  }catch{return deny();}}});
}
module.exports={createDailySafetyRevisionRecoveryService};
