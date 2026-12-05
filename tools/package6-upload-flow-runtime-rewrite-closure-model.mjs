// Injected preparation only. Import/construction never dispatches, installs on
// an SDK, opens a transport or grants ownership. Native host wiring is UNRUN.
import {checkUploadFlowRewriteRequest,checkUploadFlowRewriteCompletion} from './package6-upload-flow-runtime-copy-contract.mjs';
import {isDeepStrictEqual} from 'node:util';
import {createHash} from 'node:crypto';
import {isCurrentDocumentObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
const denied=()=>Object.assign(Error('P6_UPLOAD_REWRITE_WITNESS_DENIED'),{code:'P6_UPLOAD_REWRITE_WITNESS_DENIED'});
const own=(row,key)=>{const d=Object.getOwnPropertyDescriptor(row??{},key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();return d.value;};
const freeze=row=>{for(const value of Object.values(row))if(value&&typeof value==='object')freeze(value);return Object.freeze(row);};
function snapshot(value,depth=0,budget={nodes:0}){
  if(++budget.nodes>128||depth>8)throw denied();
  if(typeof value==='string'){if(value.length>2048)throw denied();return value;}
  if(typeof value==='number'&&Number.isSafeInteger(value))return value;
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw denied();
  const out={};
  for(const key of Reflect.ownKeys(value)){
    if(typeof key!=='string'||['__proto__','constructor','prototype'].includes(key))throw denied();
    out[key]=snapshot(own(value,key),depth+1,budget);
  }
  return out;
}
function projectResponse(response){
  if(!response||![Object.prototype,null].includes(Object.getPrototypeOf(response))||'rewriteToken' in response)throw denied();
  const resource=own(response,'resource');
  if(!resource||![Object.prototype,null].includes(Object.getPrototypeOf(resource)))throw denied();
  return {kind:own(response,'kind'),done:own(response,'done'),objectSize:own(response,'objectSize'),totalBytesRewritten:own(response,'totalBytesRewritten'),
    resource:Object.fromEntries(['bucket','name','generation','metageneration','size','contentType'].map(key=>[key,own(resource,key)]))};
}
export function createUploadFlowRewriteClosureCandidate({plan,source,journal,request}){
  if(typeof journal!=='function'||typeof request!=='function')throw denied();
  // Snapshot only the fixed source identity, not a caller-mutable observation.
  const capturedSource=Object.freeze(Object.fromEntries(['bucket','path','generation','metageneration','size','contentType','sha256'].map(key=>[key,own(source,key)])));
  const currentDocument=isCurrentDocumentObjectPlan(plan),sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
  let started=false,pending=false,used=false,closed=false,unsafe=false,receipt=null,stage='IDLE';
  function poison(at){unsafe=true;stage=at;return denied();}
  function append(row){if(journal(JSON.stringify(row)+'\n')!==true)throw denied();}
  return Object.freeze({
    begin(){if(started||unsafe||closed)throw poison('BEGIN');started=true;},
    invoke(options,callback){
      if(!started||used||pending||closed||unsafe||typeof callback!=='function')throw poison('SCOPE');
      used=true;stage='REQUEST';let dispatch;
      try{
        // Private descriptor-only copy: a journal callback cannot change the
        // already-validated method/path/preconditions/body before dispatch.
        dispatch=snapshot(options);
        checkUploadFlowRewriteRequest(plan,{source:capturedSource,request:dispatch});
        // Durable create-new journal/fdatasync is the future host's job. An
        // injected true result is only the contract, never proof of durability.
        append({version:1,kind:'PLANNED_REWRITE',source:plan.objects[0],destination:plan.objects[1],sourceGeneration:capturedSource.generation,
          sourceMetageneration:capturedSource.metageneration,destinationIfGenerationMatch:0,
          ...(currentDocument?{requestSha256:sha(dispatch)}:{})});
        if(unsafe||closed)throw denied();
      }catch{throw poison('PREFLIGHT');}
      pending=true;stage='RPC';let called=false,notified=false;
      const notify=(...args)=>{notified=true;try{return callback(...args);}catch(error){poison('CALLBACK_FAILED');throw error;}};
      const complete=(error,response)=>{
        if(called||closed){poison('LATE_CALLBACK');return;}called=true;
        if(error){pending=false;poison('RPC_FAILED');return notify(error,response);}
        try{
          stage='RESPONSE';
          // Inspect raw completion BEFORE projection. Never strip a token or
          // fabricate an empty response to make a continuation look complete.
          const projection=projectResponse(response);
          checkUploadFlowRewriteCompletion(plan,{response:projection});
          receipt=freeze({version:1,request:1,sourceGeneration:capturedSource.generation,sourceMetageneration:capturedSource.metageneration,
            destination:projection.resource,ownershipCredit:false,cleanupReady:false});
          append({version:1,kind:'OBSERVED_REWRITE_RESPONSE',request:1,destination:projection.resource,
            ...(currentDocument?{responseSha256:sha(projection)}:{})});
          const fresh=projectResponse(response);checkUploadFlowRewriteCompletion(plan,{response:fresh});
          if(!isDeepStrictEqual(fresh,projection))throw denied();
          if(unsafe||closed)throw denied();stage='CAPTURED';
        }catch{receipt=null;pending=false;return notify(poison('RESPONSE_FAILED'));}
        pending=false;return notify(null,response); // SAME SDK response unchanged.
      };
      try{return request(dispatch,complete);}catch(error){
        // A synchronous callback consumer error is not another RPC callback.
        if(notified){poison('CALLBACK_OR_RETURN_FAILED');throw error;}
        pending=false;throw poison('DISPATCH_FAILED');
      }
    },
    take(){if(!started||!used||pending||closed||unsafe||!receipt)throw poison('TAKE');closed=true;return receipt;},
    cancel(){if(pending)throw poison('PENDING');closed=true;receipt=null;},
    diagnostic(){return Object.freeze({stage,pending,used,closed,unsafe,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
