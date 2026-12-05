// INACTIVE. Future separately approved host injects native SDK ports; no SDK
// import/app construction/RPC on module import. Replies are synthetic streams.
import {PassThrough,Readable} from 'node:stream';
import {isDeepStrictEqual} from 'node:util';
import {prepareUploadFlowRuntimePlan} from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedReadback} from './package6-upload-flow-runtime-owned-readback.mjs';
const deny=()=>{throw Error('P6_UPLOAD_READBACK_DENIED');};
const own=(v,k)=>{const d=Object.getOwnPropertyDescriptor(v??{},k);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;};
function inherited(v,k){for(let p=Object.getPrototypeOf(v),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,k);if(d){if(!Object.hasOwn(d,'value'))return deny();return d.value;}}return deny();}
export async function qualifyUploadReadbackMethods({apps,storage,Timestamp,syntheticCredential}){
  let stage='INITIAL',assertion='INITIAL',primary=null,app,closed=false,metadataReplies=0,streamReplies=0,streamBytes=0,index=-1;
  const bindings=[],streams=[];
  try{
    if(!syntheticCredential||apps.getApps().length!==0)return deny();
    const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'f'.repeat(32),nowMillis:Date.now(),Timestamp});
    stage='APP';app=apps.initializeApp({projectId:plan.project,storageBucket:plan.objects[0].bucket,credential:syntheticCredential},'pal-p6-upload-owned-readback');
    if(app?.options?.projectId!==plan.project||app.options.storageBucket!==plan.objects[0].bucket||app.options.credential!==syntheticCredential)return deny();
    stage='PROVIDER';const provider=storage.getStorage(app);if(provider?.app!==app)return deny();
    const buckets=plan.objects.map(object=>provider.bucket(object.bucket)),transport=own(buckets[0],'parent');
    if(!transport||buckets.some((b,i)=>own(b,'parent')!==transport||own(b,'name')!==plan.objects[i].bucket))return deny();
    const row=()=>({bucket:plan.objects[index].bucket,name:plan.objects[index].path,generation:index===0?'123':'456',metageneration:'2',
      size:'9',contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'}});
    Object.defineProperty(transport,'request',{configurable:false,writable:false,value:function(raw,callback){
      assertion='METADATA_REQUEST';
      if(this!==transport||index<0||index>1||metadataReplies>=4||raw.method!==undefined||raw.uri!==`b/${plan.objects[index].bucket}/o/${encodeURIComponent(plan.objects[index].path)}`
        ||!isDeepStrictEqual(raw.qs,{generation:index===0?123:456})||typeof callback!=='function')return deny();
      metadataReplies++;assertion='METADATA_CALLBACK';callback(null,row(),{});
    }});
    for(index=0;index<2;index++){
      stage=index===0?'SOURCE_READ':'SCAN_READ';assertion='INSTANCE';const object=plan.objects[index],file=buckets[index].file(object.path,{generation:index===0?'123':'456'});
      Object.defineProperty(file,'requestStream',{configurable:false,writable:false,value:function(raw){
        assertion='STREAM_REQUEST';
        if(this!==file||streamReplies!==index||raw.uri!==''||!isDeepStrictEqual(raw.qs,{alt:'media',generation:index===0?123:456})
          ||!isDeepStrictEqual(raw.headers,{'Accept-Encoding':'gzip','Cache-Control':'no-store',Range:'bytes=0-8'}))return deny();
        streamReplies++;const body=Readable.from([Buffer.from(plan.expectedBytes.utf8)]),request=new PassThrough();streams.push(body,request);
        const headers={'content-type':'application/pdf','content-length':'9','content-range':'bytes 0-8/9','x-goog-stored-content-encoding':'identity'};
        Object.assign(body,{statusCode:206,headers,request:{agent:{destroy(){}}},toJSON:()=>({headers})});
        // Wait until native File.createReadStream installs response/error
        // handlers; no listener, socket, HTTP call, timer or live object exists.
        queueMicrotask(()=>{try{assertion='STREAM_RESPONSE';request.emit('response',body);request.end();}
          catch{request.destroy(Error('P6_UPLOAD_READBACK_RESPONSE_DENIED'));body.destroy();}});return request;
      }});
      assertion='BIND';const binding=bindUploadFlowOwnedReadback({plan,index,file,FileType:inherited(file,'constructor'),bucket:buckets[index],storage:own(file,'storage'),
        generation:index===0?'123':'456',metageneration:'2',expectedGetMetadata:inherited(file,'getMetadata'),expectedCreateReadStream:inherited(file,'createReadStream')});
      bindings.push(binding);assertion='READ';const result=await binding.read();assertion='RESULT';
      streamBytes+=result.bytes.length;
      if(result.bytes.toString()!==plan.expectedBytes.utf8||result.snapshot.path!==object.path||result.ownershipCredit||result.cleanupReady||result.executionReady)return deny();
      if(binding.diagnostic().unsafe)return deny();binding.close();
    }
  }catch{primary=stage;}
  finally{
    for(const binding of bindings)try{binding.close();}catch{if(!primary)primary='BINDING_CLOSE';}
    for(const stream of streams)try{stream.destroy();}catch{if(!primary)primary='STREAM_CLOSE';}
    try{if(app)await apps.deleteApp(app);closed=apps.getApps().length===0;}catch{closed=false;}
  }
  if(primary||!closed||metadataReplies!==4||streamReplies!==2||streamBytes!==18||streams.some(s=>!s.destroyed))throw Error('P6_UPLOAD_READBACK_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closed?'PASS':'FAILED')+'|ASSERTION_'+assertion);
  return Object.freeze({readbackCases:2,metadataReplies,streamReplies,streamBytes,appsRemaining:0,nativeQualified:false,storageOwnershipQualified:false,executionReady:false});
}
