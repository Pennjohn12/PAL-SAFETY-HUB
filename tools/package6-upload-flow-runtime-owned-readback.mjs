// INACTIVE host binding. No SDK imports, client construction or IO on import.
// Ports are synthetic in tests; native read/stream/closure semantics UNQUALIFIED.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
const denied=()=>Object.assign(Error('P6_UPLOAD_OWNED_READBACK_DENIED'),{code:'P6_UPLOAD_OWNED_READBACK_DENIED'});
function own(object,key){const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function method(object,key){for(let p=Object.getPrototypeOf(object),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}}throw denied();}
function version(value){if(typeof value!=='string'||value.length>40||!/^[1-9][0-9]*$/.test(value))throw denied();return value;}
function metadata(value){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw denied();
  const keys=Reflect.ownKeys(value);if(keys.length>12)throw denied();
  const result={};
  for(const key of keys){if(typeof key!=='string'||key.length>80||['__proto__','constructor','prototype'].includes(key))throw denied();
    const text=own(value,key);if(typeof text!=='string'||text.length>2048)throw denied();result[key]=text;}
  return Object.freeze(result);
}
export function bindUploadFlowOwnedReadback({plan,index,file,FileType,bucket,storage,generation,metageneration,expectedGetMetadata,expectedCreateReadStream}){
  validateUploadFlowObjectPlan(plan);
  if(![0,1].includes(index)||typeof FileType!=='function'||typeof expectedGetMetadata!=='function'||typeof expectedCreateReadStream!=='function')throw denied();
  version(generation);version(metageneration);const nativeGeneration=Number(generation);
  if(!Number.isSafeInteger(nativeGeneration)||String(nativeGeneration)!==generation)throw denied();
  const object=plan.objects[index],captured={bucket,storage,name:object.path,baseUrl:'/o',id:encodeURIComponent(object.path),generation:nativeGeneration};
  let used=false,closed=false,unsafe=false,pending=false,stream=null,cancel=null,closureFailure=false;
  function scope(){
    if(closed||unsafe||!file||Object.getPrototypeOf(file)!==own(FileType,'prototype'))throw denied();
    for(const [key,value]of Object.entries(captured))if(own(file,key)!==value)throw denied();
    if(own(bucket,'parent')!==storage||own(bucket,'name')!==object.bucket)throw denied();
    for(const [key,expected]of [['getMetadata',expectedGetMetadata],['createReadStream',expectedCreateReadStream]]){
      if(Object.hasOwn(file,key)||method(file,key)!==expected)throw denied();
    }
  }
  scope();
  function snapshot(reply){
    if(!Array.isArray(reply)||reply.length<1||reply.length>2)throw denied();
    const raw=own(reply,'0');
    const projected={bucket:own(raw,'bucket'),path:own(raw,'name'),generation:version(own(raw,'generation')),
      metageneration:version(own(raw,'metageneration')),size:own(raw,'size'),contentType:own(raw,'contentType'),
      cacheControl:own(raw,'cacheControl'),metadata:metadata(own(raw,'metadata'))};
    if(projected.bucket!==object.bucket||projected.path!==object.path||projected.generation!==generation||projected.metageneration!==metageneration
      ||projected.size!==String(plan.expectedBytes.size)||projected.contentType!==plan.expectedBytes.contentType||projected.cacheControl!=='private, no-store, max-age=0')throw denied();
    projected.size=plan.expectedBytes.size;return Object.freeze(projected);
  }
  function destroy(){if(!stream)return;const owned=stream;stream=null;try{owned.destroy();}catch{closureFailure=true;unsafe=true;}}
  async function bytes(){
    scope();
    // Retained File.createReadStream uses the generation-bound File and a Range
    // header. No download(destination), local file write, retry or unbounded buffer.
    const value=expectedCreateReadStream.call(file,{start:0,end:plan.expectedBytes.size-1});
    stream=value;
    try{
      if(!stream||typeof stream.on!=='function'||typeof stream.removeListener!=='function'||typeof stream.destroy!=='function')throw denied();
      // A late error must poison evidence even AFTER end, while final metadata
      // is pending. Keep a payload-free listener through owned stream disposal.
      stream.on('error',()=>{unsafe=true;if(cancel)cancel();});scope();
    }
    catch(error){destroy();throw error;}
    return new Promise((resolve,reject)=>{
      let settled=false,total=0;const chunks=[],owned=stream;
      function detach(){
        let clean=true;cancel=null;
        for(const [name,fn]of [['data',data],['error',error],['end',end],['close',close]]){
          try{owned.removeListener(name,fn);}catch{clean=false;closureFailure=true;unsafe=true;}
        }
        return clean;
      }
      function finish(failure){
        if(settled)return;settled=true;const clean=detach();
        // Cleanup callbacks may fail/reenter, but cannot prevent settlement.
        if(failure||!clean||unsafe||closed){unsafe=true;destroy();reject(denied());}
        else resolve(Buffer.concat(chunks,total)); // Retain owned stream until final disposal, not merely end.
      }
      function data(chunk){try{scope();if(!Buffer.isBuffer(chunk)||total+chunk.length>plan.expectedBytes.size)throw denied();total+=chunk.length;chunks.push(Buffer.from(chunk));}catch{finish(true);}}
      function error(){finish(true);}
      function end(){try{scope();if(total!==plan.expectedBytes.size)throw denied();finish(false);}catch{finish(true);}}
      function close(){if(!settled)finish(true);}
      cancel=()=>finish(true);
      try{
        for(const [name,fn]of [['error',error],['close',close],['end',end],['data',data]]){
          if(settled){detach();return;}scope();owned.on(name,fn);
          // newListener or an injected registration callback can close us before
          // the listener is actually installed. Detach again after that frame.
          if(settled){detach();return;}scope();
        }
      }catch{finish(true);detach();}
    });
  }
  return Object.freeze({
    async read(){
      if(used||closed||unsafe)throw denied();used=true;pending=true;
      try{
        scope();const before=snapshot(await expectedGetMetadata.call(file));scope();
        const content=await bytes();scope();
        const after=snapshot(await expectedGetMetadata.call(file));scope();
        if(!isDeepStrictEqual(before,after)||createHash('sha256').update(content).digest('hex')!==plan.expectedBytes.sha256)throw denied();
        return Object.freeze({snapshot:after,bytes:content,ownershipCredit:false,cleanupReady:false,executionReady:false});
      }catch{unsafe=true;throw denied();}
      finally{pending=false;destroy();if(closureFailure||unsafe||closed)throw denied();}
    },
    close(){if(closed)return;closed=true;if(cancel)cancel();destroy();},
    diagnostic(){return Object.freeze({used,closed,unsafe,pending,closureFailure,transportClosureQualified:false,ownershipCredit:false,cleanupReady:false,executionReady:false});}
  });
}
