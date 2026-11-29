import {createLinkedFieldHistoryController} from './linked-field-history-controller.js';

// UNWIRED browser composition. Supplied callables must be created by the future
// reviewed Firebase Functions configuration. This module imports no SDK, grants
// no authority, installs no listener/route and never falls back to Firestore.
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const SUB=/^s_[0-9a-f]{64}(?![\s\S])/;
const deny=()=>{throw Error('FIELD_HISTORY_TRANSPORT_UNAVAILABLE');};
function copy(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [key,d.value];}));
}
function string(value,pattern){if(typeof value!=='string'||!pattern.test(value))return deny();return value;}
function selector(value){
  const v=copy(value,['actorUid','projectId']);
  return {actorUid:string(v.actorUid,UID),projectId:string(v.projectId,ID)};
}
function decisionRequest(value){
  const v=copy(value,['action','projectId','submissionId','reviewerUid','expectedVersion','correlationId','idempotencyKey']);
  if(!['grant','revoke'].includes(v.action)||!Number.isSafeInteger(v.expectedVersion)||v.expectedVersion<0||v.expectedVersion>=Number.MAX_SAFE_INTEGER)return deny();
  return Object.freeze({action:v.action,projectId:string(v.projectId,ID),submissionId:string(v.submissionId,SUB),
    reviewerUid:string(v.reviewerUid,UID),expectedVersion:v.expectedVersion,correlationId:string(v.correlationId,KEY),
    idempotencyKey:string(v.idempotencyKey,KEY)});
}
export function createLinkedFieldHistoryBrowserComposition(options){
  let v,ports;
  try{
    v=copy(options,['callables','getContext','render','clear','readActivationMode']);
    ports=copy(v.callables,['getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1']);
    if([...Object.values(ports),v.getContext,v.render,v.clear,v.readActivationMode].some(fn=>typeof fn!=='function'))return deny();
    Object.freeze(v);Object.freeze(ports);
  }catch{return deny();}
  let generation=0;
  const enabled=()=>{if(v.readActivationMode()!=='enabled')return deny();};
  const context=()=>selector(v.getContext());
  const controller=createLinkedFieldHistoryController({getContext:v.getContext,render:v.render,clear:v.clear,
    readRecord:async request=>{
      enabled();const result=await ports.getLinkedEmployeeFieldRecordV1(request);enabled();
      return copy(result,['data']).data; // Controller validates/copies before rendering.
    }});
  return Object.freeze({
    reset(){generation++;return controller.reset();},
    async load(submissionId){
      generation++;
      try{enabled();return await controller.load(submissionId);}
      catch{controller.reset();return Object.freeze({status:'denied'});}
    },
    async changeReviewer(value){
      const token=++generation;let invoked=false;
      if(!controller.reset())return Object.freeze({status:'denied'});
      try{
        enabled();const start=context(),request=decisionRequest(value);
        if(request.projectId!==start.projectId)return deny();
        if(token!==generation)return Object.freeze({status:'ignored'});
        invoked=true;const response=await ports.changeIncidentReviewerV1(request);
        if(token!==generation)return Object.freeze({status:'ignored'});
        const result=copy(copy(response,['data']).data,['status','action','version','correlationId']);
        if(result.status!=='recorded'||result.action!==request.action||result.version!==request.expectedVersion+1||
          result.correlationId!==request.correlationId)return deny();
        const now=context();enabled();
        if(token!==generation)return Object.freeze({status:'ignored'});
        if(now.actorUid!==start.actorUid||now.projectId!==start.projectId){controller.reset();return Object.freeze({status:'ignored'});}
        return Object.freeze(result);
      }catch{
        if(token!==generation)return Object.freeze({status:'ignored'});
        controller.reset();
        // An invoked mutation may have committed before a response was lost.
        // Never assert rollback, generate another key or automatically retry.
        return Object.freeze({status:invoked?'unconfirmed':'denied'});
      }
    }
  });
}
