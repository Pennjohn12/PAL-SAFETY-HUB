// Inactive pre-authentication boundary preparation. No SDK import/installation,
// stream reads, network, object/file IO, ownership or cleanup authority.
import {isDeepStrictEqual} from 'node:util';
import {checkUploadFlowObjectMutationRequest,inspectUploadMutationSeams} from './package6-upload-flow-runtime-mutation-contract.mjs';
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {validateUploadFlowObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createUploadFlowMutationWitness} from './package6-upload-flow-runtime-mutation-witness.mjs';
const command=Symbol.for('GCCL_GCS_CMD');
const denied=()=>Object.assign(Error('P6_UPLOAD_CREATE_ENVELOPE_DENIED'),{code:'P6_UPLOAD_CREATE_ENVELOPE_DENIED'});
function record(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)throw denied();
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();return d.value;});
}
function parts(value){
  if(!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype||Reflect.ownKeys(value).length!==3||value.length!==2)throw denied();
  return [0,1].map(index=>{const d=Object.getOwnPropertyDescriptor(value,String(index));if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();return d.value;});
}
// Actual retained util.makeWritableStream constructs this envelope before
// File.request authentication. The opaque body must be a host-captured stream,
// not caller-supplied bytes/readback. Identity match is NOT content provenance.
export function projectUploadFlowCreateEnvelope(plan,raw,expectedStream){
  validateUploadFlowWritePaths(plan,[]);
  if(!expectedStream||typeof expectedStream!=='object')throw denied();
  const [method,uri,qs,timeout,maxRetries,multipart,cmd]=record(raw,['method','uri','qs','timeout','maxRetries','multipart',command]);
  if(timeout!==0||maxRetries!==0||cmd!==undefined)throw denied();
  const [metadataPart,dataPart]=parts(multipart);
  const [type,text]=record(metadataPart,['Content-Type','body']);
  const [dataType,body]=record(dataPart,['Content-Type','body']);
  if(type!=='application/json'||typeof text!=='string'||text.length>4096||body!==expectedStream)throw denied();
  let metadata;try{metadata=JSON.parse(text);}catch{throw denied();}
  // util uses JSON.stringify: reject duplicate keys/noncanonical encodings,
  // not merely the parser's last-value interpretation of attacker input.
  if(JSON.stringify(metadata)!==text||dataType!==plan.expectedBytes.contentType)throw denied();
  const request={method,uri,qs,metadata};
  try{checkUploadFlowObjectMutationRequest(plan,{kind:'create',before:null,request});}catch{throw denied();}
  return request;
}
// ServiceObject.setMetadata bypasses File.request, but calls this.request_.
// This projects the BEFORE-request_ envelope using an independently captured
// owned-file scope. It neither installs an override nor asserts scope provenance.
export function projectUploadFlowMetadataEnvelope(plan,raw,before,fileScope){
  validateUploadFlowObjectPlan(plan);
  const [bucket,path,baseUrl,id]=record(fileScope,['bucket','path','baseUrl','id']);
  if(bucket!==plan.objects[0].bucket||path!==plan.objects[0].path||baseUrl!=='/o'||id!==encodeURIComponent(path))throw denied();
  const [method,uri,qs,json]=record(raw,['method','uri','qs','json']);
  if(uri!=='')throw denied();
  const request={method,uri:`o/${id}`,qs,json};
  try{checkUploadFlowObjectMutationRequest(plan,{kind:'metadata',before,request});}catch{throw denied();}
  return request;
}
export function inspectUploadFlowCreateEnvelopeSource(read){
  const seams=inspectUploadMutationSeams(read);
  return Object.freeze({sourcePins:seams.pins,seam:'FILE_REQUEST_BEFORE_AUTHENTICATION',
    projectedRequestOnly:true,streamIdentityOnly:true,metadataNeedsOwnedRequestUnderscoreBinding:true,nativeInstalled:false,
    contentProvenance:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}
export function createUploadFlowCreateEnvelopeBoundary({plan,stream,journal,request}){
  if(!stream||typeof stream!=='object'||typeof journal!=='function'||typeof request!=='function')throw denied();
  let used=false,closed=false,unsafe=false,pending=false;
  const poison=()=>{unsafe=true;return denied();};
  return Object.freeze({
    invoke(raw,callback){
      if(used||closed||unsafe||typeof callback!=='function')throw poison();used=true;
      let before;
      try{
        before=projectUploadFlowCreateEnvelope(plan,raw,stream);
        // Do not journal raw envelopes/streams/capabilities or private metadata.
        // Reuse the existing creation intent slot/schema, NOT a ninth journal
        // line or a new event kind. A future host must use one admission owner.
        const planned={version:1,kind:'PLANNED_SOURCE_CREATE',object:plan.objects[0],request:1,
          sourceGeneration:null,previousMetageneration:null,conditionalCreateObserved:true,conditionalMetadataObserved:false};
        if(journal(JSON.stringify(planned)+'\n')!==true||closed||unsafe)throw denied();
        if(!isDeepStrictEqual(projectUploadFlowCreateEnvelope(plan,raw,stream),before))throw denied();
      }catch{throw poison();}
      pending=true;let called=false;
      const complete=(...args)=>{
        if(called||closed||unsafe){poison();return;}called=true;pending=false;
        try{return callback(...args);}catch(error){poison();throw error;}
      };
      try{return request(raw,complete);}catch(error){pending=false;poison();throw error;}
    },
    close(){closed=true;if(pending){unsafe=true;throw denied();}},
    diagnostic(){return Object.freeze({used,closed,unsafe,pending,nativeInstalled:false,
      responseValidated:false,contentProvenance:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
function projectResource(body){
  if(!body||![Object.prototype,null].includes(Object.getPrototypeOf(body)))throw denied();
  const result={};
  for(const key of ['bucket','name','generation','metageneration','size','contentType','cacheControl','metadata']){
    const d=Object.getOwnPropertyDescriptor(body,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();
    result[key]=d.value;
  }
  // SDK resource bodies include additional provider metadata; never copy it
  // into minimal observations or journals, and never fill absent fields.
  return result;
}
// Composes the raw pre-auth envelope with the existing intent/response witness.
// Only the existing witness journals: no duplicate admission or ninth line.
// Future native host must bind request to the exact owned File.request_ seam.
export function createUploadFlowCreateEnvelopeWitness({plan,stream,journal,request}){
  if(!stream||typeof stream!=='object'||typeof journal!=='function'||typeof request!=='function')throw denied();
  return envelopeWitness({plan,kind:'create',before:null,journal,request,
    project:value=>projectUploadFlowCreateEnvelope(plan,value,stream)});
}
export function createUploadFlowMetadataEnvelopeWitness({plan,before,fileScope,journal,request}){
  if(typeof journal!=='function'||typeof request!=='function')throw denied();
  return envelopeWitness({plan,kind:'metadata',before,journal,request,
    project:value=>projectUploadFlowMetadataEnvelope(plan,value,before,fileScope)});
}
function envelopeWitness({plan,kind,before,journal,request,project}){
  let raw,body,response,projection,dispatchFailure,used=false;
  const witness=createUploadFlowMutationWitness({plan,kind,before,journal,
    request:(canonical,complete)=>{
      if(!isDeepStrictEqual(project(raw),canonical))throw denied();
      try{return request(raw,(error,currentBody,currentResponse)=>{
          body=currentBody;response=currentResponse;
          if(error)return complete(error);
          try{projection=projectResource(body);}catch{return complete(denied());}
          return complete(null,projection);
        });
      }catch(error){dispatchFailure=error;throw error;}
    }});
  return Object.freeze({
    invoke(value,callback){
      if(used||typeof callback!=='function')throw denied();used=true;raw=value;
      let canonical;
      try{canonical=project(raw);}catch{witness.close();throw denied();}
      try{return witness.invoke(canonical,error=>{
          if(!error&&!isDeepStrictEqual(projectResource(body),projection))throw denied();
          return callback(error,body,response);
        });
      }catch(error){if(dispatchFailure!==undefined)throw dispatchFailure;throw error;}
    },
    take:()=>witness.take(),close:()=>witness.close(),diagnostic:()=>witness.diagnostic()
  });
}
