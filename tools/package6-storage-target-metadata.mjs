// INACTIVE metadata collector. Import does not obtain credentials, invoke any
// request, load an SDK, access app/object data or create a file/process/timer.
// Future invocation needs separately approved authenticated execution/evidence.
const PROJECT='pal-safety-hub-staging';
const PROJECT_URL='https://cloudresourcemanager.googleapis.com/v3/projects/'+PROJECT+'?fields=name%2CprojectId%2Cstate';
const FIELDS='items(name,projectNumber,location,iamConfiguration(uniformBucketLevelAccess(enabled),publicAccessPrevention),versioning(enabled),retentionPolicy(retentionPeriod,isLocked),defaultEventBasedHold),nextPageToken';
const BUCKETS_URL='https://storage.googleapis.com/storage/v1/b?project='+PROJECT+'&maxResults=10&fields='+encodeURIComponent(FIELDS);
const fail=code=>{throw Object.assign(Error('P6_STORAGE_METADATA_DENIED'),{safeCode:code});};
function own(value,key,optional=false){
  const d=Object.getOwnPropertyDescriptor(value??{},key);
  if(!d&&optional)return undefined;
  if(!d||!Object.hasOwn(d,'value'))return fail('RESPONSE_SHAPE');return d.value;
}
function plain(value){if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail('RESPONSE_SHAPE');return value;}
function text(value,pattern,max){if(typeof value!=='string'||value.length>max||/[\r\n\0]/.test(value)||!pattern.test(value))return fail('RESPONSE_SHAPE');return value;}
function bool(value){if(typeof value!=='boolean')return fail('RESPONSE_SHAPE');return value;}
async function bounded(response,signal){
  let reader;try{
    reader=response.body?.getReader();if(!reader)return fail('RESPONSE_BODY');const chunks=[];let size=0;
    for(;;){const value=await reader.read();if(signal.aborted)return fail('DEADLINE');if(value.done)break;
      if(!(value.value instanceof Uint8Array)||(size+=value.value.byteLength)>65536)return fail('RESPONSE_CAP');chunks.push(Buffer.from(value.value));}
    return plain(JSON.parse(Buffer.concat(chunks).toString('utf8')));
  }finally{try{await reader?.cancel();}catch{}try{reader?.releaseLock();}catch{}}
}
export const P6_STORAGE_METADATA_SCOPE=Object.freeze({project:PROJECT,urls:Object.freeze([PROJECT_URL,BUCKETS_URL]),
  operations:2,maxBuckets:10,maxResponseBytes:65536,readOnly:true,objectLists:false,automaticPagination:false,
  deadlineEnforced:false,cancellationBounded:false,independentClosureVerified:false,executionReady:false});
export async function collectP6StorageTargetMetadata(options){
  // Token stays only in the supplied request's in-memory Authorization header.
  // Never return/log/embed it in URLs, arguments, environment or evidence.
  let phase='SCOPE';
  try{
    plain(options);if(Reflect.ownKeys(options).length!==3)return fail('SCOPE');
    const token=own(options,'token'),request=own(options,'request'),signal=own(options,'signal');
    if(typeof token!=='string'||!token||token.length>4096||/[\r\n\0]/.test(token)||typeof request!=='function'||!signal)return fail('SCOPE');
    phase='PROJECT';
    // Abort observation is cooperative, not a wall-clock deadline. An injected
    // request/read/cancel may never settle. Future approved host MUST supervise
    // its owned process and bound transport/closure; this module cannot do so.
    async function get(url){
      if(signal.aborted)return fail('DEADLINE');
      const response=await request(url,{method:'GET',redirect:'error',signal,headers:{Authorization:'Bearer '+token,Accept:'application/json'}});
      if(signal.aborted){try{await response.body?.cancel();}catch{}return fail('DEADLINE');}
      if(response.status!==200){try{await response.body?.cancel();}catch{}return fail('HTTP_DENIED');}
      return bounded(response,signal);
    }
    const project=await get(PROJECT_URL),name=text(own(project,'name'),/^projects\/[1-9][0-9]*$/,64);
    if(own(project,'projectId')!==PROJECT||own(project,'state')!=='ACTIVE')return fail('PROJECT_MISMATCH');
    const projectNumber=name.slice('projects/'.length);phase='BUCKETS';const data=await get(BUCKETS_URL);
    const items=own(data,'items',true)??[];
    if(!Array.isArray(items)||Object.getPrototypeOf(items)!==Array.prototype||items.length>10)return fail('RESPONSE_SHAPE');
    const names=new Set(),buckets=[];
    for(let index=0;index<items.length;index++){
      const item=plain(own(items,String(index))),bucket=text(own(item,'name'),/^[a-z0-9][a-z0-9._-]+[a-z0-9]$/,222);
      if(names.has(bucket)||own(item,'projectNumber')!==projectNumber)return fail('BUCKET_PROJECT_MISMATCH');names.add(bucket);
      const row={name:bucket,projectNumber,location:text(own(item,'location'),/^[A-Z0-9-]+$/,64)};
      const iam=own(item,'iamConfiguration',true);
      if(iam!==undefined){plain(iam);const uniform=own(iam,'uniformBucketLevelAccess',true),access=own(iam,'publicAccessPrevention',true);
        if(uniform!==undefined)row.uniformBucketLevelAccess=bool(own(plain(uniform),'enabled'));
        if(access!==undefined)row.publicAccessPrevention=text(access,/^(?:enforced|inherited|unspecified)$/,32);}
      const versioning=own(item,'versioning',true);if(versioning!==undefined)row.versioningEnabled=bool(own(plain(versioning),'enabled'));
      const hold=own(item,'defaultEventBasedHold',true);if(hold!==undefined)row.defaultEventBasedHold=bool(hold);
      const retention=own(item,'retentionPolicy',true);
      if(retention!==undefined){plain(retention);row.retentionPolicy={retentionPeriod:text(own(retention,'retentionPeriod'),/^[0-9]+$/,32)};
        const locked=own(retention,'isLocked',true);if(locked!==undefined)row.retentionPolicy.isLocked=bool(locked);}
      buckets.push(Object.freeze(row));
    }
    const page=own(data,'nextPageToken',true);if(page!==undefined)text(page,/^[^\r\n\0]*$/,4096);
    // No opaque page token retained, follow-up request, bucket selection or
    // implied write/cleanup authority. Metadata cannot establish empty/test-only.
    if(signal.aborted)return fail('DEADLINE');
    return Object.freeze({project:PROJECT,projectNumber,metadataReads:2,buckets:Object.freeze(buckets),
      incomplete:typeof page==='string'&&page.length>0,targetSelected:false,writeAuthorized:false,cleanupAuthorized:false,
      deadlineEnforced:false,cancellationBounded:false,independentClosureVerified:false,executionReady:false,
      scope:'PROJECT_AND_BUCKET_METADATA_ONLY_NOT_CONTENTS_IAM_GRANTS_OR_WORKFLOW_ACCEPTANCE'});
  }catch(error){
    let code;try{code=Object.getOwnPropertyDescriptor(error??{},'safeCode')?.value;}catch{}
    if(!['SCOPE','DEADLINE','RESPONSE_SHAPE','RESPONSE_BODY','RESPONSE_CAP','PROJECT_MISMATCH','BUCKET_PROJECT_MISMATCH','HTTP_DENIED'].includes(code))code='UNAVAILABLE';
    throw Object.assign(Error('P6_STORAGE_METADATA_'+phase+'_'+code),{safeCode:code});
  }
}
