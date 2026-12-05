// Future separately approved local SDK qualifier. No SDK import/IO on import.
// All backend replies are injected BEFORE authentication; never real deletion.
import {prepareUploadFlowRuntimePlan} from './package6-upload-flow-runtime-plan.mjs';
import {prepareUploadOwnedDeleteRequests} from './package6-upload-flow-runtime-delete-contract.mjs';
import {bindUploadFlowOwnedDelete} from './package6-upload-flow-runtime-owned-delete.mjs';
const deny=()=>{throw Error('P6_UPLOAD_DELETE_QUALIFIER_DENIED');};
const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;};
function inherited(value,key){for(let p=Object.getPrototypeOf(value),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))return deny();return d.value;}}return deny();}
export async function qualifyUploadDeleteMethods({apps,storage,Timestamp,syntheticCredential}){
  let stage='INITIAL',assertion='INITIAL',app=null,active=null,primary=null,closed=false,callbackFailure=false,deletes=0,metadata=0,cases=0,transport=null;
  try{
    if(!syntheticCredential||apps.getApps().length!==0)return deny();
    const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'a'.repeat(32),nowMillis:Date.now(),Timestamp});
    const observations=plan.objects.map((object,index)=>({...object,generation:index?'456':'123',metageneration:index?'1':'2',
      size:plan.expectedBytes.size,contentType:plan.expectedBytes.contentType,sha256:plan.expectedBytes.sha256}));
    const candidate=prepareUploadOwnedDeleteRequests(plan,observations);
    stage='APP';app=apps.initializeApp({projectId:plan.project,storageBucket:plan.objects[0].bucket,credential:syntheticCredential},'pal-p6-upload-delete-methods');
    if(app?.options?.projectId!==plan.project||app.options.storageBucket!==plan.objects[0].bucket||app.options.credential!==syntheticCredential)return deny();
    stage='PROVIDER';const provider=storage.getStorage(app);if(provider?.app!==app)return deny();
    const firstBucket=provider.bucket(plan.objects[0].bucket);transport=own(firstBucket,'parent');
    if(own(transport,'baseUrl')!=='https://storage.googleapis.com/storage/v1'||own(transport,'timeout')!==undefined
      ||typeof own(transport,'makeAuthenticatedRequest')!=='function'||Object.hasOwn(transport,'request'))return deny();
    const retry=own(transport,'retryOptions');if(!retry||typeof own(retry,'autoRetry')!=='boolean')return deny();
    // ONLY this fresh synthetic app's client. New Files must capture false as
    // instanceRetryValue; no process/global SDK or dependency modification.
    retry.autoRetry=false;
    let expectedIndex=-1,expectedPhase='DELETE';
    Object.defineProperty(transport,'makeAuthenticatedRequest',{configurable:false,writable:false,value:function(raw,callback){
      let delivered=false;const deliver=(...args)=>{delivered=true;return callback(...args);};
      try{
        assertion='AUTH_CONTEXT';if(this!==transport||expectedIndex<0||typeof callback!=='function'||own(retry,'autoRetry')!==false)return deny();
        const row=candidate.requests[expectedIndex],keys=Reflect.ownKeys(raw),deleting=expectedPhase==='DELETE';
        const allowed=deleting?['method','uri','qs','timeout','headers','projectId']:['uri','qs','timeout','headers','projectId'];
        assertion='REQUEST_KEYS';if(keys.some(key=>!allowed.includes(key))||keys.length!==((deleting?5:4)+(Object.hasOwn(raw,'projectId')?1:0)))return deny();
        assertion='REQUEST_TARGET';if(own(raw,'uri')!=='https://storage.googleapis.com/storage/v1/'+row.request.uri||own(raw,'timeout')!==undefined
          ||(Object.hasOwn(raw,'projectId')&&own(raw,'projectId')!==plan.project))return deny();
        // Storage8.4 Service.request_ calls decorateHeaders BEFORE this seam.
        // With no caller headers it adds exactly these three keys and a random
        // UUIDv4 also embedded in x-goog-api-client. This is SDK metadata, NOT
        // authority or a receipt. Do not accept arbitrary idempotency/auth headers.
        assertion='HEADER_KEYS';const headers=own(raw,'headers');
        if(!headers||Reflect.ownKeys(headers).length!==3||Reflect.ownKeys(headers).some(key=>!['User-Agent','x-goog-api-client','x-goog-gcs-idempotency-token'].includes(key)))return deny();
        assertion='HEADER_VALUE';
        for(const key of ['User-Agent','x-goog-api-client']){const value=own(headers,key);if(typeof value!=='string'||value.length===0||value.length>512||/[^\x20-\x7e]/.test(value))return deny();}
        assertion='HEADER_TOKEN';const token=own(headers,'x-goog-gcs-idempotency-token');
        if(typeof token!=='string'||token.length!==36||!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(token))return deny();
        assertion='HEADER_ASSOCIATION';const tracking=own(headers,'x-goog-api-client'),parts=tracking.split(' '),invocations=parts.filter(value=>value.startsWith('gccl-invocation-id/'));
        if(invocations.length!==1||invocations[0]!=='gccl-invocation-id/'+token)return deny();
        assertion='QUERY';
        const query=own(raw,'qs'),expected=deleting?row.request.qs:{generation:Number(row.generation)};
        if(!query||Reflect.ownKeys(query).length!==Object.keys(expected).length)return deny();for(const key of Object.keys(expected))if(own(query,key)!==expected[key])return deny();
        assertion='METHOD';
        if(deleting){if(own(raw,'method')!=='DELETE')return deny();deletes++;expectedPhase='ABSENCE';return deliver(null,{},{});}
        if(Object.hasOwn(raw,'method'))return deny();metadata++;expectedPhase='COMPLETE';return deliver(Object.assign(Error('P6_SYNTHETIC_VERSION_ABSENT'),{code:404}),null,{});
      }catch{callbackFailure=true;if(delivered){assertion='CALLBACK_DELIVERY';throw Error('P6_UPLOAD_DELETE_CALLBACK_FAILURE');}return callback(Error('P6_UPLOAD_DELETE_INJECTED_FAILURE'));}
    }});
    for(let index=0;index<2;index++){
      stage=index?'SCAN_DELETE':'SOURCE_DELETE';assertion='INSTANCE';expectedIndex=index;expectedPhase='DELETE';
      const row=observations[index],bucket=provider.bucket(row.bucket),file=bucket.file(row.path,{generation:row.generation});
      if(own(bucket,'parent')!==transport||own(file,'storage')!==transport||own(file,'instanceRetryValue')!==false)return deny();
      assertion='BIND';active=bindUploadFlowOwnedDelete({candidate,index,file,FileType:inherited(file,'constructor'),bucket,storage:transport,StorageType:inherited(transport,'constructor'),
        expectedDelete:inherited(file,'delete'),expectedRequest:inherited(transport,'request'),expectedGetMetadata:inherited(file,'getMetadata'),assertOpen:()=>{if(callbackFailure)return deny();}});
      assertion='REMOVE';const result=await active.remove();assertion='RESULT';
      if(!result.versionAbsent||result.requests!==1||result.ownershipCredit||result.executionReady||active.diagnostic().metadataRequests!==1
        ||active.diagnostic().unsafe||expectedPhase!=='COMPLETE'||Object.hasOwn(transport,'request'))return deny();
      active.close();active=null;cases++;
    }
  }catch{primary=stage;}
  finally{
    try{if(active)active.close();}catch{if(!primary)primary='BINDING_CLOSE';}
    try{if(app)await apps.deleteApp(app);closed=apps.getApps().length===0;}catch{closed=false;}
  }
  if(primary||!closed||callbackFailure||cases!==2||deletes!==2||metadata!==2)throw Error('P6_UPLOAD_DELETE_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closed?'PASS':'FAILED')+'|ASSERTION_'+assertion);
  return Object.freeze({methodCases:2,injectedDeleteReplies:2,injectedMetadata404s:2,appsRemaining:0,
    nativeQualified:false,storageOwnershipQualified:false,storageRuntimeQualified:false,executionReady:false});
}
