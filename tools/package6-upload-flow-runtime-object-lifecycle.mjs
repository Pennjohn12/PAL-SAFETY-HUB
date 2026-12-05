// Inactive fixture controller. Import performs no SDK, object or filesystem IO.
// Native provenance, durable journal and transport closure need a separate run.
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedCreateScope} from './package6-upload-flow-runtime-owned-create-scope.mjs';
import {bindUploadFlowOwnedFileRequests} from './package6-upload-flow-runtime-owned-file-binding.mjs';
import {createUploadFlowRewriteClosureCandidate} from './package6-upload-flow-runtime-rewrite-closure-model.mjs';
const denied=()=>Error('P6_UPLOAD_LIFECYCLE_DENIED');
const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;};
function inherited(value,key){for(let p=Object.getPrototypeOf(value),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}}throw denied();}
export function createUploadFlowObjectLifecycle({plan,journal,assertOpen}){
  validateUploadFlowWritePaths(plan,[]);
  if(typeof journal!=='function'||typeof assertOpen!=='function')throw denied();
  let phase='NEW',closed=false,unsafe=false,busy=false,active=null,created=null,patched=null,copied=null;
  const failures=[],observers=[];
  const note=code=>{unsafe=true;if(!failures.includes(code))failures.push(code);};
  function current(){assertOpen();if(observers.some(binding=>binding.diagnostic().unsafe))note('OBSERVER_UNSAFE');if(closed||unsafe)throw denied();}
  function append(line){current();const result=journal(line);current();if(result!==true)throw denied();return true;}
  async function run(expected,next,bind,operation,record){
    current();if(busy||phase!==expected||typeof operation!=='function'){note('ORDER');throw denied();}
    busy=true;let primary=null;
    try{
      active=bind();observers.push(active);current();await operation();current();
      const result=active.take();current();if(active.diagnostic().unsafe)throw denied();record(result);phase=next;return result;
    }catch{note('PRIMARY_'+next);primary=denied();throw primary;}
    finally{
      try{if(active){if(typeof active.close==='function')active.close();else active.cancel();if(active.diagnostic().unsafe)note('OBSERVER_UNSAFE');}}
      catch{note('OBSERVER_CLOSE');if(!primary)throw denied();}
      finally{active=null;busy=false;}
    }
  }
  function sourceResource(receipt){
    return {bucket:plan.objects[0].bucket,name:plan.objects[0].path,generation:receipt.sourceGeneration,
      metageneration:receipt.metageneration,size:String(plan.expectedBytes.size),contentType:plan.expectedBytes.contentType,
      cacheControl:'private, no-store, max-age=0',metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'}};
  }
  return Object.freeze({
    async create(options,operation){
      const result=await run('NEW','CREATED',()=>bindUploadFlowOwnedCreateScope({...options,plan,journal:append}),operation,value=>{created=value;});
      current();return result;
    },
    async metadata(options,operation){
      const result=await run('CREATED','PATCHED',()=>bindUploadFlowOwnedFileRequests({...options,plan,kind:'metadata',before:sourceResource(created),journal:append}),operation,value=>{
        if(value.sourceGeneration!==created.sourceGeneration){note('GENERATION');throw denied();}patched=value;});
      current();return result;
    },
    async copy({file,FileType,bucket,storage,expectedRequest},operation){
      const result=await run('PATCHED','COPIED',()=>{
        if(typeof FileType!=='function'||typeof expectedRequest!=='function'||Object.getPrototypeOf(file)!==own(FileType,'prototype')
          ||own(file,'bucket')!==bucket||own(file,'storage')!==storage||own(bucket,'parent')!==storage||own(bucket,'name')!==plan.objects[0].bucket
          ||own(file,'name')!==plan.objects[0].path||own(file,'generation')!==Number(patched.sourceGeneration)
          ||Object.hasOwn(bucket,'request')||inherited(bucket,'request')!==expectedRequest||!Object.isExtensible(bucket))throw denied();
        const source={...plan.objects[0],generation:patched.sourceGeneration,metageneration:patched.metageneration,
          size:plan.expectedBytes.size,contentType:plan.expectedBytes.contentType,sha256:plan.expectedBytes.sha256};
        const owns=()=>{const d=Object.getOwnPropertyDescriptor(bucket,'request');return d?.value===intercept&&d.configurable===true&&d.writable===false&&d.enumerable===false;};
        const scope=()=>{current();if(!owns()||inherited(bucket,'request')!==expectedRequest||own(file,'bucket')!==bucket
          ||own(file,'storage')!==storage||own(bucket,'parent')!==storage||own(bucket,'name')!==source.bucket
          ||own(file,'name')!==source.path||own(file,'generation')!==Number(source.generation))throw denied();};
        const witness=createUploadFlowRewriteClosureCandidate({plan,source,journal:append,request:(raw,callback)=>{
          scope();return expectedRequest.call(bucket,raw,(...args)=>{try{scope();}catch{note('COPY_SCOPE');return callback(denied());}return callback(...args);});
        }});
        function intercept(raw,callback){if(this!==bucket){note('COPY_RECEIVER');throw denied();}scope();return witness.invoke(raw,callback);}
        const restore=()=>{if(!owns()||!Reflect.deleteProperty(bucket,'request')){note('COPY_RESTORE');throw denied();}};
        Object.defineProperty(bucket,'request',{value:intercept,configurable:true,writable:false,enumerable:false});witness.begin();
        return {take(){scope();const value=witness.take();restore();return value;},
          close(){let primary;try{witness.cancel();}catch(error){primary=error;}try{if(Object.hasOwn(bucket,'request'))restore();}catch(error){primary??=error;}if(primary)throw primary;},
          diagnostic:()=>witness.diagnostic()};
      },operation,value=>{copied=value;});
      current();return result;
    },
    receipt(){current();if(busy||phase!=='COPIED'||!created||!patched||!copied)throw denied();return copied;},
    close(){closed=true;if(active){try{if(typeof active.close==='function')active.close();else active.cancel();}catch{note('OBSERVER_CLOSE');throw denied();}}if(busy){note('BUSY_CLOSE');throw denied();}},
    diagnostic(){return Object.freeze({phase,closed,unsafe:unsafe||observers.some(binding=>binding.diagnostic().unsafe),busy,failures:Object.freeze([...failures]),
      nativeQualified:false,durabilityQualified:false,ownershipCredit:false,cleanupReady:false,executionReady:false});}
  });
}
