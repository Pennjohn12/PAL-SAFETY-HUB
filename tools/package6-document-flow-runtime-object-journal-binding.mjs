// Inactive bridge to the SAME bounded journey journal. No raw-row append,
// SDK, transport, IO, session creation, PUT or cleanup on import/construction.
import {types,isDeepStrictEqual} from 'node:util';
import {validateUploadFlowObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
const denied=()=>Error('P6_DOCUMENT_OBJECT_JOURNAL_BINDING_DENIED');
function own(value,key){if(!value||types.isProxy(value))throw denied();const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function exact(value,keys){
  if(!value||types.isProxy(value)||Object.getPrototypeOf(value)!==Object.prototype||Reflect.ownKeys(value).length!==keys.length)throw denied();
  return Object.fromEntries(keys.map(key=>[key,own(value,key)]));
}
export function createDocumentObjectJournalBinding({plan,journal}){
  validateUploadFlowObjectPlan(plan);
  if(plan.scope!=='CURRENT_DOCUMENT_TWO_OBJECT_PREPARATION')throw denied();
  const before=own(journal,'beforeObject'),after=own(journal,'afterObject'),diagnostic=own(journal,'diagnostic');
  if([before,after,diagnostic].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  let phase='METADATA',pending=null,unsafe=false,closed=false,busy=false,completed=0;
  function fail(){unsafe=true;throw denied();}
  function healthy(){
    if(unsafe||closed)return fail();
    const d=Reflect.apply(diagnostic,journal,[]);
    if(unsafe||closed)return fail();
    if(own(d,'unsafe')!==false||own(d,'closed')!==false)return fail();
  }
  function object(actual,index){if(!isDeepStrictEqual(exact(actual,['bucket','path']),plan.objects[index]))return fail();}
  function append(line){
    if(unsafe||closed||busy)return fail();
    busy=true;
    try{
      healthy();
      if(typeof line!=='string'||Buffer.byteLength(line)>16384)return fail();
      const row=JSON.parse(line);
      if(JSON.stringify(row)+'\n'!==line)return fail();
      if(row.kind==='PLANNED_SOURCE_METADATA'){
        exact(row,['version','kind','object','request','sourceGeneration','previousMetageneration','conditionalCreateObserved','conditionalMetadataObserved','requestSha256']);
        object(row.object,0);
        if(phase!=='METADATA'||pending||row.version!==1||row.request!==1||row.conditionalCreateObserved!==false||row.conditionalMetadataObserved!==false)return fail();
        pending={kind:'SOURCE_METADATA',token:Reflect.apply(before,journal,[{kind:'SOURCE_METADATA',authorizationId:plan.request.authorizationId,requestSha256:row.requestSha256,sourceGeneration:row.sourceGeneration,sourceMetageneration:row.previousMetageneration}])};
      }else if(row.kind==='OBSERVED_SOURCE_METADATA'){
        exact(row,['version','kind','request','object','sourceGeneration','metageneration','ownershipCredit','cleanupReady','responseSha256']);object(row.object,0);
        if(!pending||pending.kind!=='SOURCE_METADATA'||row.version!==1||row.request!==1||row.ownershipCredit!==false||row.cleanupReady!==false)return fail();
        Reflect.apply(after,journal,[pending.token,{responseSha256:row.responseSha256,generation:row.sourceGeneration,metageneration:row.metageneration}]);
        pending=null;phase='COPY';completed++;
      }else if(row.kind==='PLANNED_REWRITE'){
        exact(row,['version','kind','source','destination','sourceGeneration','sourceMetageneration','destinationIfGenerationMatch','requestSha256']);object(row.source,0);object(row.destination,1);
        if(phase!=='COPY'||pending||row.version!==1||row.destinationIfGenerationMatch!==0)return fail();
        pending={kind:'SCAN_COPY',token:Reflect.apply(before,journal,[{kind:'SCAN_COPY',authorizationId:plan.request.authorizationId,requestSha256:row.requestSha256,sourceGeneration:row.sourceGeneration,sourceMetageneration:row.sourceMetageneration}])};
      }else if(row.kind==='OBSERVED_REWRITE_RESPONSE'){
        exact(row,['version','kind','request','destination','responseSha256']);
        const dest=exact(row.destination,['bucket','name','generation','metageneration','size','contentType']);
        if(!pending||pending.kind!=='SCAN_COPY'||row.version!==1||row.request!==1||dest.bucket!==plan.objects[1].bucket||dest.name!==plan.objects[1].path
          ||dest.size!==String(plan.expectedBytes.size)||dest.contentType!==plan.expectedBytes.contentType)return fail();
        Reflect.apply(after,journal,[pending.token,{responseSha256:row.responseSha256,generation:dest.generation,metageneration:dest.metageneration}]);
        pending=null;phase='DONE';completed++;
      }else return fail();
      if(unsafe||closed)return fail();return true;
    }catch{return fail();}finally{busy=false;}
  }
  return Object.freeze({append,
    close(){closed=true;if(pending||busy)return fail();},
    diagnostic:()=>Object.freeze({phase,pending:pending!==null,unsafe,closed,completed,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      missing:Object.freeze(['INDEPENDENT_NATIVE_SESSION_AND_RESUMABLE_PUT_WITNESSES','NATIVE_PROJECTED_DIGEST_ASSOCIATION','REAL_JOURNAL_DURABILITY_AND_TRANSPORT_CLOSURE'])})
  });
}
