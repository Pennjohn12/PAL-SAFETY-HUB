// SOURCE preparation: captures the owned startSimpleUpload_ frame, then reads
// Duplexify._writable independently of the multipart request. No SDK evaluation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedFileRequests} from './package6-upload-flow-runtime-owned-file-binding.mjs';
const denied=()=>Object.assign(Error('P6_UPLOAD_CREATE_SCOPE_DENIED'),{code:'P6_UPLOAD_CREATE_SCOPE_DENIED'});
const own=(object,key)=>{const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;};
function method(object,key){for(let p=Object.getPrototypeOf(object),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}}throw denied();}
const descriptor=(object,key,value)=>{const d=Object.getOwnPropertyDescriptor(object,key);return d?.value===value&&d.configurable===true&&d.writable===false&&d.enumerable===false;};
function install(object,key,value){Object.defineProperty(object,key,{value,configurable:true,writable:false,enumerable:false});}
function remove(object,key,value){if(!descriptor(object,key,value)||!Reflect.deleteProperty(object,key))throw denied();}
export function inspectUploadOwnedStreamSource(read=()=>fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/duplexify@4.1.3/node_modules/duplexify/index.js')){
  const raw=read();if(!Buffer.isBuffer(raw)||raw.length!==5983)throw denied();
  const sha=createHash('sha256').update(raw).digest('hex');
  if(sha!=='f4b5f98eb1a2cd1c5329afb133039d8a63ccd56d7180e813b273b6a62ac198f8')throw denied();
  return Object.freeze({bytes:raw.length,sha256:sha,field:'_writable',nativeQualified:false,contentProvenance:false,executionReady:false});
}
export function bindUploadFlowOwnedCreateScope({plan,file,FileType,bucket,storage,expectedRequest,expectedStart,journal}){
  validateUploadFlowWritePaths(plan,[]);
  if(!file||typeof FileType!=='function'||Object.getPrototypeOf(file)!==own(FileType,'prototype')||typeof expectedStart!=='function'||typeof expectedRequest!=='function'
    ||method(file,'startSimpleUpload_')!==expectedStart||method(file,'request_')!==expectedRequest||Object.hasOwn(file,'request_')||Object.hasOwn(file,'startSimpleUpload_')
    ||!Object.isExtensible(file)||own(file,'generation')!==0)throw denied();
  let used=false,closed=false,unsafe=false,dup=null,stream=null,binding=null;
  const poison=()=>{unsafe=true;return denied();};
  function scope(){
    try{return !closed&&!unsafe&&descriptor(file,'startSimpleUpload_',start)&&dup!==null&&stream!==null&&own(dup,'_writable')===stream;}
    catch{unsafe=true;return false;}
  }
  function intercept(raw,callback){
    if(this!==file||closed||unsafe||!used||!dup||binding||!descriptor(file,'request_',intercept))throw poison();
    // The stream is captured from the owned SDK start frame, NOT raw.multipart.
    try{
      stream=own(dup,'_writable');if(!stream||typeof stream!=='object')throw denied();
      remove(file,'request_',intercept);
      binding=bindUploadFlowOwnedFileRequests({plan,kind:'create',file,FileType,bucket,storage,expectedRequest,stream,journal,validateScope:scope});
    }catch{throw poison();}
    return file.request_(raw,callback);
  }
  function start(value,options){
    if(this!==file||closed||unsafe||used||!descriptor(file,'startSimpleUpload_',start)||!descriptor(file,'request_',intercept))throw poison();
    used=true;
    try{
      // Native Duplexify starts with an OWN null writable; retained util later
      // sets it before request_. Reject an already-bound or accessor frame.
      if(!value||typeof value!=='object'||own(value,'_writable')!==null)throw denied();dup=value;
      return expectedStart.call(file,value,options);
    }catch(error){unsafe=true;throw error;}
  }
  install(file,'request_',intercept);
  try{install(file,'startSimpleUpload_',start);}catch(error){remove(file,'request_',intercept);throw error;}
  return Object.freeze({
    take(){
      if(!binding||!scope())throw poison();const receipt=binding.take();
      try{remove(file,'startSimpleUpload_',start);closed=true;return receipt;}catch{closed=true;throw poison();}
    },
    close(){
      if(closed)return;closed=true;let primary;
      try{if(binding)binding.close();else if(Object.hasOwn(file,'request_'))remove(file,'request_',intercept);}catch(error){unsafe=true;primary=error;}
      try{remove(file,'startSimpleUpload_',start);}catch(error){unsafe=true;if(!primary)primary=error;}
      if(primary)throw primary;
    },
    diagnostic(){return Object.freeze({used,closed,unsafe:unsafe||binding?.diagnostic().unsafe===true,streamCaptured:stream!==null,
      nativeQualified:false,contentProvenance:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
