// Inactive synthetic-fixture cleanup binding. No SDK import or IO on import.
// Source/model preparation is not permission to invoke this with native ports.
import {checkUploadOwnedDeleteInvocation,checkUploadOwnedDeleteRequest} from './package6-upload-flow-runtime-delete-contract.mjs';
const denied=()=>Error('P6_UPLOAD_OWNED_DELETE_DENIED');
const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;};
function inherited(value,key){for(let p=Object.getPrototypeOf(value),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}}throw denied();}
export function bindUploadFlowOwnedDelete({candidate,index,file,FileType,bucket,storage,StorageType,expectedDelete,expectedRequest,expectedGetMetadata,assertOpen}){
  if(![0,1].includes(index)||typeof FileType!=='function'||typeof StorageType!=='function'||typeof assertOpen!=='function'
    ||![expectedDelete,expectedRequest,expectedGetMetadata].every(value=>typeof value==='function'))throw denied();
  const row=candidate?.requests?.[index];
  checkUploadOwnedDeleteInvocation(candidate,index,{options:row?.callOptions,retryAuto:false});
  let used=false,closed=false,unsafe=false,pending=false,requests=0,metadataRequests=0,metadataError=null,phase='DELETE',absent=false;
  const retry=own(storage,'retryOptions');
  function base(){
    assertOpen();if(closed||unsafe||Object.getPrototypeOf(file)!==own(FileType,'prototype')||Object.getPrototypeOf(storage)!==own(StorageType,'prototype')
      ||own(file,'bucket')!==bucket||own(file,'storage')!==storage||own(bucket,'parent')!==storage||own(bucket,'name')!==row.bucket
      ||own(file,'name')!==row.path||own(file,'baseUrl')!=='/o'||own(file,'id')!==encodeURIComponent(row.path)||own(file,'generation')!==Number(row.generation)
      ||own(storage,'retryOptions')!==retry||own(retry,'autoRetry')!==false
      ||Object.hasOwn(file,'delete')||inherited(file,'delete')!==expectedDelete||Object.hasOwn(file,'getMetadata')||inherited(file,'getMetadata')!==expectedGetMetadata
      ||inherited(storage,'request')!==expectedRequest)throw denied();
  }
  const owns=()=>{const d=Object.getOwnPropertyDescriptor(storage,'request');return d?.value===intercept&&d.configurable===true&&d.writable===false&&d.enumerable===false;};
  function restored(){base();if(Object.hasOwn(storage,'request'))throw denied();}
  function intercept(raw,callback){
    try{
      base();if(this!==storage||!pending||!owns()||typeof callback!=='function')throw denied();
      const deleting=phase==='DELETE';
      if(deleting){if(requests!==0)throw denied();checkUploadOwnedDeleteRequest(candidate,index,{method:own(raw,'method'),uri:own(raw,'uri'),qs:own(raw,'qs'),retryAuto:own(retry,'autoRetry')});}
      else{const qs=own(raw,'qs');if(phase!=='ABSENCE'||metadataRequests!==0||Object.hasOwn(raw,'method')||own(raw,'uri')!==row.request.uri
        ||!qs||Reflect.ownKeys(qs).length!==1||own(qs,'generation')!==Number(row.generation))throw denied();}
      // Pinned ServiceObject.request_ always adds interceptors_ and may add
      // projectId before reaching this Storage.request seam. This fixture has
      // no custom/encryption interceptors. Never allow arbitrary extra fields.
      const keys=Reflect.ownKeys(raw),interceptors=own(raw,'interceptors_');
      if(!Array.isArray(interceptors)||Object.getPrototypeOf(interceptors)!==Array.prototype
        ||Object.getOwnPropertyDescriptor(interceptors,'length')?.value!==0||Reflect.ownKeys(interceptors).length!==1
        ||keys.some(key=>!['method','uri','qs','interceptors_','projectId'].includes(key))
        ||keys.length!==((deleting?4:3)+(Object.hasOwn(raw,'projectId')?1:0))
        ||(Object.hasOwn(raw,'projectId')&&own(raw,'projectId')!=='pal-safety-hub-staging'))throw denied();
      if(deleting)requests++;else metadataRequests++;
      let called=false;
      return expectedRequest.call(storage,raw,(...args)=>{
        if(called){unsafe=true;return;}called=true;
        try{base();if(!pending||!owns())throw denied();}catch{unsafe=true;return callback(denied());}
        if(!deleting)metadataError=args[0];return callback(...args);
      });
    }catch{unsafe=true;throw denied();}
  }
  function restore(){if(!owns()||!Reflect.deleteProperty(storage,'request')){unsafe=true;throw denied();}}
  base();if(Object.hasOwn(storage,'request')||!Object.isExtensible(storage))throw denied();
  return Object.freeze({
    async remove(){
      if(used||closed||unsafe)throw denied();used=true;pending=true;let primary=null,installed=false;
      try{
        base();Object.defineProperty(storage,'request',{value:intercept,configurable:true,writable:false,enumerable:false});installed=true;
        const options={...row.callOptions};checkUploadOwnedDeleteInvocation(candidate,index,{options,retryAuto:own(retry,'autoRetry')});
        await expectedDelete.call(file,options);base();if(requests!==1||!owns())throw denied();phase='ABSENCE';
        // DELETE success alone does not establish absence. Exact version-bound
        // metadata lookup must independently return the provider's numeric404.
        let missing=false;try{await expectedGetMetadata.call(file);}catch(error){if(error!==metadataError||Object.getOwnPropertyDescriptor(error??{},'code')?.value!==404)throw denied();missing=true;}
        base();if(!missing||metadataRequests!==1||!owns())throw denied();restore();installed=false;restored();absent=true;
        return Object.freeze({versionAbsent:true,requests,ownershipCredit:false,cleanupReady:false,executionReady:false});
      }catch{unsafe=true;primary=denied();throw primary;}
      finally{pending=false;if(installed){try{restore();}catch{if(!primary)throw denied();}}}
    },
    close(){closed=true;if(pending){unsafe=true;throw denied();}},
    diagnostic(){return Object.freeze({used,closed,unsafe,pending,requests,metadataRequests,versionAbsent:absent,nativeQualified:false,
      ownershipCredit:false,cleanupReady:false,executionReady:false});}
  });
}
