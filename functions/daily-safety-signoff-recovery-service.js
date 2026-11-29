'use strict';
const {createHash}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {createDailySafetyRevisionSignatureService}=require('./daily-safety-revision-signature-v2-service');
const {createDailySafetyRevisionCompletionService}=require('./daily-safety-revision-completion-service');
const VERSION='daily-safety-revision-signature-v2',HEX=/^[a-f0-9]{64}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety recovery is unavailable.'),{code:'permission-denied'});};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
// INACTIVE own-operation reload recovery. No list, arbitrary path, actor/body
// authority, signature response, new writes, fabricated sessions or auto retry.
function createDailySafetySignoffRecoveryService(options){
  const v=Object.freeze(exact(options,['db','authApi','now','readActivationMode','readTimestamp','canUseLegacyFieldForm']));
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function recover(kind,request){try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const keys=['projectId','revisionId','expectedRevisionFingerprint',...(kind==='signature'?['slotId']:[]),'correlationId','idempotencyKey'];
    const data=exact(own(request,'data'),keys);
    scalar(data.projectId,/^[A-Za-z0-9_-]{1,128}(?![\s\S])/);scalar(data.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/);
    scalar(data.expectedRevisionFingerprint,HEX);
    for(const k of ['correlationId','idempotencyKey'])scalar(data[k],/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/);
    if(kind==='signature')scalar(data.slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/);
    Object.freeze(data);
    // No transaction write capability is provided to any delegated reconciler.
    const db=Object.freeze({doc:p=>v.db.doc(p),collection:p=>v.db.collection(p),runTransaction:(fn,settings)=>v.db.runTransaction(tx=>fn(Object.freeze({get:r=>tx.get(r)})),settings)});
    const readPorts={...v,db,authApi:bound.authApi},ports={...readPorts,serverTimestamp:deny};
    await bound.authApi.getUser(bound.auth.uid);gate();
    let original=data;
    if(kind==='signature'){
      const reader=createDailySafetyRevisionSignoffReader(readPorts);
      const selector=Object.freeze({projectId:data.projectId,revisionId:data.revisionId,slotId:data.slotId});
      const operationId=hash([VERSION,'operation',bound.auth.uid,data.idempotencyKey]);
      original=await db.runTransaction(async tx=>{
        gate();const permission=await reader.authorizeStoredSignerInTransaction(tx,bound.auth,selector);
        if(permission.allowed!==true||permission.actorUid!==bound.auth.uid||permission.revisionFingerprint!==data.expectedRevisionFingerprint)return deny();
        const snap=await tx.get(db.doc('dailySafetyRevisionSignoffOperations/'+operationId));
        gate();if(!snap||snap.exists!==true||typeof snap.data!=='function')return deny();
        const row=exact(snap.data(),['schemaVersion','operationId','requestFingerprint','correlationId','request','result','createdAt']);
        if(row.schemaVersion!==VERSION||row.operationId!==operationId||row.correlationId!==data.correlationId)return deny();
        scalar(row.requestFingerprint,HEX);
        const stored=exact(row.request,['projectId','revisionId','slotId','expectedRevisionFingerprint','signature','confirmed','correlationId','idempotencyKey']);
        for(const k of keys)if(stored[k]!==data[k])return deny();
        if(typeof stored.signature!=='string'||stored.signature.length>200000||!stored.signature.trim()||stored.confirmed!==true)return deny();
        const copy=Object.freeze({...stored});
        // Existing V2 fingerprint uses the service's canonical insertion order.
        const ordered={projectId:copy.projectId,revisionId:copy.revisionId,slotId:copy.slotId,expectedRevisionFingerprint:copy.expectedRevisionFingerprint,
          signature:copy.signature,confirmed:true,correlationId:copy.correlationId,idempotencyKey:copy.idempotencyKey};
        if(row.requestFingerprint!==hash([VERSION,bound.auth.uid,ordered]))return deny();
        await bound.authApi.getUser(bound.auth.uid);gate();return Object.freeze(ordered);
      },{maxAttempts:3});
      gate();await bound.authApi.getUser(bound.auth.uid);gate();
    }
    const service=kind==='signature'?createDailySafetyRevisionSignatureService(ports):createDailySafetyRevisionCompletionService(ports);
    const result=await service[kind==='signature'?'reconcileRevisionSignature':'reconcileRevisionCompletion']({auth:bound.auth,data:original});
    gate();await bound.authApi.getUser(bound.auth.uid);gate();
    const receipt=exact(result,kind==='signature'?['status','signatureId','revisionId','slotId','correlationId']:['status','completionId','revisionId','correlationId']);
    if(receipt.status!==(kind==='signature'?'signature-recorded-awaiting-completion':'revision-completed')||receipt.revisionId!==data.revisionId||receipt.correlationId!==data.correlationId||kind==='signature'&&receipt.slotId!==data.slotId)return deny();
    scalar(receipt[kind==='signature'?'signatureId':'completionId'],HEX);return Object.freeze(receipt);
  }catch{return deny();}}
  return Object.freeze({recoverMyDailySafetySignature:request=>recover('signature',request),recoverMyDailySafetyCompletion:request=>recover('completion',request)});
}
module.exports={createDailySafetySignoffRecoveryService};
