// INACTIVE installation source. No SDK import, client construction or IO.
// Tests bind synthetic instances only. Native host/type/method provenance and
// actual transport association remain separately unqualified.
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {validateUploadFlowObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createUploadFlowCreateEnvelopeWitness,createUploadFlowMetadataEnvelopeWitness} from './package6-upload-flow-runtime-creation-envelope.mjs';
const denied=()=>Object.assign(Error('P6_UPLOAD_OWNED_FILE_BINDING_DENIED'),{code:'P6_UPLOAD_OWNED_FILE_BINDING_DENIED'});
function own(object,key){const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function inherited(object,key){
  let current=Object.getPrototypeOf(object);
  for(let n=0;current&&n<8;n++,current=Object.getPrototypeOf(current)){
    const d=Object.getOwnPropertyDescriptor(current,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}
  }
  throw denied();
}
export function bindUploadFlowOwnedFileRequests({plan,kind,file,FileType,bucket,storage,expectedRequest,stream,before,journal,validateScope=()=>true}){
  if(kind==='metadata')validateUploadFlowObjectPlan(plan);else validateUploadFlowWritePaths(plan,[]);
  if(!['create','metadata'].includes(kind)||typeof FileType!=='function'||typeof expectedRequest!=='function'||typeof journal!=='function'||typeof validateScope!=='function'
    ||!file||Object.getPrototypeOf(file)!==own(FileType,'prototype')||Object.hasOwn(file,'request_')||!Object.isExtensible(file)
    ||inherited(file,'request_')!==expectedRequest)throw denied();
  const object=plan.objects[0];
  const captured={bucket:own(file,'bucket'),storage:own(file,'storage'),name:own(file,'name'),baseUrl:own(file,'baseUrl'),id:own(file,'id'),generation:own(file,'generation')};
  if(captured.bucket!==bucket||captured.storage!==storage||own(bucket,'parent')!==storage||own(bucket,'name')!==object.bucket
    ||captured.name!==object.path||captured.baseUrl!=='/o'||captured.id!==encodeURIComponent(object.path))throw denied();
  const generation=kind==='create'?0:Number(own(before,'generation'));
  if(!Number.isSafeInteger(generation)||generation<0||captured.generation!==generation)throw denied();
  let closed=false,unsafe=false,witness;
  const poison=()=>{unsafe=true;return denied();};
  function owns(){
    const d=Object.getOwnPropertyDescriptor(file,'request_');
    return d?.value===intercept&&d.configurable===true&&d.writable===false&&d.enumerable===false;
  }
  function assertOwned(){
    try{
      if(closed||unsafe||!owns()||Object.getPrototypeOf(file)!==own(FileType,'prototype')||inherited(file,'request_')!==expectedRequest)throw denied();
      for(const [key,value]of Object.entries(captured))if(own(file,key)!==value)throw denied();
      if(own(bucket,'parent')!==storage||own(bucket,'name')!==object.bucket)throw denied();
      if(validateScope()!==true||closed||unsafe||!owns())throw denied();
    }catch{throw poison();}
  }
  function restore(){
    // Never overwrite/delete a foreign replacement or touch a global prototype.
    if(!owns())throw poison();
    if(!Reflect.deleteProperty(file,'request_')||Object.hasOwn(file,'request_'))throw poison();
  }
  function intercept(raw,callback){
    if(this!==file)throw poison();assertOwned();
    return witness.invoke(raw,callback);
  }
  const request=(raw,callback)=>{
    assertOwned();
    return expectedRequest.call(file,raw,(...args)=>{
      try{assertOwned();}catch{
        // close() already reported pending/uncertain closure. Do not reenter
        // the disposed consumer; keep that operation unconfirmed instead.
        const error=poison();if(closed)return;return callback(error);
      }
      return callback(...args);
    });
  };
  witness=kind==='create'
    ?createUploadFlowCreateEnvelopeWitness({plan,stream,journal,request})
    :createUploadFlowMetadataEnvelopeWitness({plan,before,journal,request,fileScope:{bucket:object.bucket,path:object.path,baseUrl:captured.baseUrl,id:captured.id}});
  Object.defineProperty(file,'request_',{value:intercept,configurable:true,writable:false,enumerable:false});
  try{assertOwned();}catch(error){if(owns())Reflect.deleteProperty(file,'request_');throw error;}
  return Object.freeze({
    take(){
      assertOwned();const receipt=witness.take();
      try{restore();closed=true;return receipt;}catch(error){unsafe=true;closed=true;throw error;}
    },
    close(){
      if(closed)return;closed=true;let primary;
      try{witness.close();}catch(error){unsafe=true;primary=error;}
      try{restore();}catch(error){unsafe=true;if(!primary)primary=error;}
      if(primary)throw primary;
    },
    diagnostic(){return Object.freeze({...witness.diagnostic(),closed,unsafe:unsafe||witness.diagnostic().unsafe,
      ownedMethodPresent:owns(),nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
