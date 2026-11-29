// Injected MODEL witness only. Not an SDK observer or raw transport adapter.
// Future host must prove actual raw request/response association independently.
import {isDeepStrictEqual} from 'node:util';
import {createHash} from 'node:crypto';
import {checkUploadFlowObjectMutationRequest,checkUploadFlowObjectMutation} from './package6-upload-flow-runtime-mutation-contract.mjs';
import {isCurrentDocumentObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
const denied=()=>Object.assign(Error('P6_UPLOAD_MUTATION_WITNESS_DENIED'),{code:'P6_UPLOAD_MUTATION_WITNESS_DENIED'});
function snapshot(value,depth=0,budget={nodes:0}){
  if(++budget.nodes>128||depth>8)throw denied();
  if(value===null)return null;
  if(typeof value==='string'&&value.length<=2048)return value;
  if(typeof value==='number'&&Number.isSafeInteger(value))return value;
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw denied();
  const out={};for(const key of Reflect.ownKeys(value)){
    const d=Object.getOwnPropertyDescriptor(value,key);
    if(typeof key!=='string'||['__proto__','constructor','prototype'].includes(key)||!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();
    out[key]=snapshot(d.value,depth+1,budget);
  }return Object.freeze(out);
}
export function createUploadFlowMutationWitness({plan,kind,before,journal,request}){
  if(!['create','metadata'].includes(kind)||typeof journal!=='function'||typeof request!=='function')throw denied();
  const capturedBefore=snapshot(before),operation=kind==='create'?'SOURCE_CREATE':'SOURCE_METADATA';
  const currentDocument=isCurrentDocumentObjectPlan(plan),sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
  let used=false,pending=false,closed=false,unsafe=false,receipt=null,stage='IDLE';
  const poison=at=>{unsafe=true;stage=at;return denied();};
  const append=row=>{if(journal(JSON.stringify(row)+'\n')!==true)throw denied();};
  return Object.freeze({
    invoke(options,callback){
      if(used||closed||unsafe||typeof callback!=='function')throw poison('SCOPE');used=true;
      let dispatch;
      try{
        stage='PREFLIGHT';dispatch=snapshot(options);
        const planned=checkUploadFlowObjectMutationRequest(plan,{kind,before:capturedBefore,request:dispatch});
        append({version:1,kind:'PLANNED_'+operation,object:plan.objects[0],request:1,
          sourceGeneration:planned.sourceGeneration,previousMetageneration:planned.previousMetageneration,
          conditionalCreateObserved:planned.conditionalCreateObserved,conditionalMetadataObserved:false,
          ...(currentDocument?{requestSha256:sha(dispatch)}:{})});
        if(unsafe||closed)throw denied();
      }catch{throw poison('PREFLIGHT');}
      pending=true;stage='DISPATCH';let called=false,notified=false;
      const notify=(...args)=>{notified=true;try{return callback(...args);}catch(error){poison('CALLBACK');throw error;}};
      const complete=(error,response)=>{
        if(called||closed){poison('LATE_CALLBACK');return;}called=true;
        if(error){pending=false;poison('PROVIDER');return notify(error,response);}
        try{
          stage='RESPONSE';const captured=snapshot(response);
          const checked=checkUploadFlowObjectMutation(plan,{kind,before:capturedBefore,request:dispatch,response:captured});
          append({version:1,kind:'OBSERVED_'+operation,request:1,object:plan.objects[0],
            sourceGeneration:checked.sourceGeneration,metageneration:checked.metageneration,ownershipCredit:false,cleanupReady:false,
            ...(currentDocument?{responseSha256:sha(captured)}:{})});
          // Neither a journal callback nor the consumer receives this snapshot.
          if(!isDeepStrictEqual(snapshot(response),captured)||unsafe||closed)throw denied();
          receipt=Object.freeze({...checked,request:1});stage='CAPTURED';
        }catch{pending=false;receipt=null;return notify(poison('RESPONSE'));}
        pending=false;return notify(null,response);
      };
      try{return request(dispatch,complete);}catch(error){
        if(notified){poison('CALLBACK_OR_RETURN');throw error;}
        pending=false;throw poison('DISPATCH');
      }
    },
    take(){if(!used||pending||closed||unsafe||!receipt)throw poison('TAKE');closed=true;return receipt;},
    close(){if(pending)throw poison('PENDING');closed=true;receipt=null;},
    diagnostic(){return Object.freeze({stage,used,pending,closed,unsafe,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
