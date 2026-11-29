// SOURCE-ONLY preparation. SDK modules/credential supplied by a future approved
// guarded host; import loads no SDK and starts no request. Native qualification
// is UNRUN. Synthetic request replies cannot prove Storage creation/ownership.
import {createRequire} from 'node:module';
import {prepareUploadFlowRuntimePlan} from './package6-upload-flow-runtime-plan.mjs';
import {createUploadFlowRewriteClosureCandidate as createUploadFlowRewriteWitness} from './package6-upload-flow-runtime-rewrite-closure-model.mjs';
import {checkUploadFlowCopyReadback} from './package6-upload-flow-runtime-object-readback.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
const deny=()=>{throw Error('P6_UPLOAD_COPY_CLOSURE_DENIED');};
export async function qualifyUploadCopyClosureMethod({apps,storage,Timestamp,syntheticCredential}){
  let stage='INITIAL',primary=null,app,closed=false,requests=0,denials=0,cancelDenials=0;
  try{
    if(!syntheticCredential||apps.getApps().length!==0)return deny();
    const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'f'.repeat(32),nowMillis:Date.now(),Timestamp});
    const [original,destination]=plan.objects;
    stage='APP';app=apps.initializeApp({projectId:plan.project,storageBucket:original.bucket,credential:syntheticCredential},'pal-p6-upload-copy-closure');
    if(app?.options?.projectId!==plan.project||app.options.storageBucket!==original.bucket||app.options.credential!==syntheticCredential)return deny();
    stage='PROVIDERS';const objects=storage.getStorage(app);if(objects?.app!==app)return deny();
    const sourceBucket=objects.bucket(original.bucket),destinationBucket=objects.bucket(destination.bucket);
    if(sourceBucket?.name!==original.bucket||destinationBucket?.name!==destination.bucket||typeof sourceBucket.request!=='function')return deny();
    const sourceFile=sourceBucket.file(original.path,{generation:'123'}),target=destinationBucket.file(destination.path);
    if(sourceFile?.name!==original.path||sourceFile.generation!==123||target?.name!==destination.path||typeof sourceFile.copy!=='function')return deny();
    const source={...original,generation:'123',metageneration:'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256};
    const metadata=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
      originalIdentity:{path:original.path,generation:'123',size:9,contentType:source.contentType,sha256:source.sha256}});
    // This exact NEW owned bucket instance only. Never replace process/global
    // transport or weaken the future host's independent network/source guards.
    let active;
    Object.defineProperty(sourceBucket,'request',{configurable:false,writable:false,value:(options,callback)=>{
      if(!active)return deny();return active.invoke(options,callback);
    }});
    for(const mode of ['success','continuation','cancel']){
      const continuation=mode==='continuation',cancelBeforeDispatch=mode==='cancel';
      stage=cancelBeforeDispatch?'COPY_CANCELED':continuation?'COPY_CONTINUATION':'COPY_SUCCESS';let calls=0;
      const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,name:destination.path,
        generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'}};
      if(continuation)response.rewriteToken='SYNTHETIC_CONTINUATION_MUST_STOP';
      active=createUploadFlowRewriteWitness({plan,source,journal:()=>{if(cancelBeforeDispatch)active.cancel();return true;},request:(_options,callback)=>{calls++;requests++;if(calls!==1)return deny();callback(null,response);}});
      active.begin();let result,error;
      try{result=await sourceFile.copy(target,{preconditionOpts:{ifSourceGenerationMatch:123,ifGenerationMatch:0},
        contentType:source.contentType,cacheControl:'private, no-store, max-age=0',metadata:{...metadata}});}catch(caught){error=caught;}
      if(cancelBeforeDispatch){
        const state=active.diagnostic();
        if(calls!==0||error?.code!=='P6_UPLOAD_REWRITE_WITNESS_DENIED'||!state.closed||!state.unsafe)return deny();
        cancelDenials++;continue;
      }
      if(calls!==1)return deny();
      if(continuation){
        if(error?.code!=='P6_UPLOAD_REWRITE_WITNESS_DENIED'||!active.diagnostic().unsafe)return deny();
        active.cancel();denials++;continue;
      }
      if(error||!Array.isArray(result)||result.length!==2||result[0]!==target||result[1]!==response)return deny();
      const receipt=active.take(),bytes=Buffer.from(plan.expectedBytes.utf8);
      const checked=checkUploadFlowCopyReadback(plan,{receipt,source:{...original,generation:'123',metageneration:'2',size:9,contentType:'application/pdf',
        cacheControl:'private, no-store, max-age=0',metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine',palSha256:source.sha256}},
        destination:{...destination,generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{...metadata}},sourceBytes:bytes,destinationBytes:Buffer.from(bytes)});
      if(!checked.contentAndVersionsMatch||checked.ownershipCredit||checked.cleanupReady||active.diagnostic().unsafe)return deny();
    }
  }catch{primary=stage;}
  finally{
    try{if(app)await apps.deleteApp(app);closed=apps.getApps().length===0;}catch{closed=false;}
  }
  if(primary||!closed||requests!==2||denials!==1||cancelDenials!==1)throw Error('P6_UPLOAD_COPY_CLOSURE_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closed?'PASS':'FAILED'));
  return Object.freeze({copyMethodCases:3,injectedReplies:2,continuationDenials:1,cancelBeforeDispatchDenials:1,appsRemaining:0,
    storageOwnershipQualified:false,storageRuntimeQualified:false,executionReady:false});
}
