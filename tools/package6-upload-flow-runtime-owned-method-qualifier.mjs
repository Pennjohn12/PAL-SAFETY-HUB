// Inactive method-qualification preparation. Ports supplied only by a future
// separately approved guarded host. No SDK imports/app construction at import.
import {createHash} from 'node:crypto';
import {prepareUploadFlowRuntimePlan} from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedCreateScope} from './package6-upload-flow-runtime-owned-create-scope.mjs';
import {bindUploadFlowOwnedFileRequests} from './package6-upload-flow-runtime-owned-file-binding.mjs';
const denied=()=>{throw Error('P6_UPLOAD_OWNED_METHOD_DENIED');};
const own=(object,key)=>{const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))return denied();return d.value;};
function inherited(object,key){for(let p=Object.getPrototypeOf(object),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))return denied();return d.value;}}return denied();}
export async function qualifyUploadOwnedMethods({apps,storage,Timestamp,syntheticCredential}){
  let stage='INITIAL',assertion='INITIAL',primary=null,app,closed=false,active,requests=0,bytesSeen=0;
  try{
    if(!syntheticCredential||apps.getApps().length!==0)return denied();
    const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'e'.repeat(32),nowMillis:Date.now(),Timestamp}),object=plan.objects[0];
    stage='APP';app=apps.initializeApp({projectId:plan.project,storageBucket:object.bucket,credential:syntheticCredential},'pal-p6-upload-owned-methods');
    if(app?.options?.projectId!==plan.project||app.options.storageBucket!==object.bucket||app.options.credential!==syntheticCredential)return denied();
    stage='PROVIDER';const provider=storage.getStorage(app);if(provider?.app!==app)return denied();
    const bucket=provider.bucket(object.bucket);if(bucket?.name!==object.bucket||typeof bucket.file!=='function')return denied();
    const cacheControl='private, no-store, max-age=0',metadata={palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'};
    const created={bucket:object.bucket,name:object.path,generation:'123',metageneration:'1',size:String(plan.expectedBytes.size),contentType:plan.expectedBytes.contentType,cacheControl,metadata:{...metadata}};
    const patched={...created,metageneration:'2',metadata:{...metadata,palSha256:plan.expectedBytes.sha256}};
    // File.request delegates to Bucket.request with the File receiver. Replacing
    // Bucket.request would bypass the File.request_ observer entirely. Instead
    // intercept only this fresh app's underlying owned Storage transport AFTER
    // both ServiceObject path projections; never replace a global prototype.
    const transport=own(bucket,'parent');
    if(!transport||typeof transport.request!=='function')return denied();
    Object.defineProperty(transport,'request',{configurable:false,writable:false,value:function(raw,callback){
      if(this!==transport)return denied();
      requests++;if(requests>2)return denied();
      if(stage==='CREATE'){
        if(requests!==1||raw.method!=='POST'||raw.uri!==`https://storage.googleapis.com/upload/storage/v1/b/${object.bucket}/o`)return denied();
        const stream=raw.multipart?.[1]?.body;if(!stream||typeof stream.on!=='function')return denied();
        const hash=createHash('sha256');let count=0,finished=false;
        const finish=(error)=>{if(finished)return;finished=true;if(error)return callback(Error('P6_UPLOAD_OWNED_STREAM_DENIED'));callback(null,created,{});};
        stream.on('data',chunk=>{if(finished)return;if(!Buffer.isBuffer(chunk)||count+chunk.length>plan.expectedBytes.size){finish(true);return;}count+=chunk.length;hash.update(chunk);});
        stream.on('error',()=>finish(true));
        stream.on('end',()=>{if(finished)return;if(count!==plan.expectedBytes.size||hash.digest('hex')!==plan.expectedBytes.sha256)return finish(true);bytesSeen=count;finish(false);});
      }else if(stage==='METADATA'){
        if(requests!==2||raw.method!=='PATCH'||raw.uri!==`b/${object.bucket}/o/${encodeURIComponent(object.path)}`)return denied();
        callback(null,patched,{});
      }else return denied();
    }});
    stage='CREATE';assertion='INSTANCE';const file=bucket.file(object.path,{generation:0}),Type=inherited(file,'constructor');
    assertion='BIND';
    active=bindUploadFlowOwnedCreateScope({plan,file,FileType:Type,bucket,storage:own(file,'storage'),
      expectedRequest:inherited(file,'request_'),expectedStart:inherited(file,'startSimpleUpload_'),journal:()=>true});
    assertion='SAVE';const result=await file.save(Buffer.from(plan.expectedBytes.utf8),{resumable:false,validation:false,preconditionOpts:{ifGenerationMatch:0},metadata:{contentType:created.contentType,cacheControl,metadata:{...metadata}}});
    assertion='RESULT';
    if(result!==undefined||requests!==1||bytesSeen!==plan.expectedBytes.size)return denied();
    assertion='TAKE';const creation=active.take();assertion='OBSERVATION';if(creation.sourceGeneration!=='123'||creation.ownershipCredit||creation.cleanupReady)return denied();active=null;
    stage='METADATA';assertion='INSTANCE';const versioned=bucket.file(object.path,{generation:'123'}),VersionedType=inherited(versioned,'constructor');
    assertion='BIND';
    active=bindUploadFlowOwnedFileRequests({plan,kind:'metadata',file:versioned,FileType:VersionedType,bucket,storage:own(versioned,'storage'),
      expectedRequest:inherited(versioned,'request_'),before:created,journal:()=>true});
    assertion='SAVE';const updated=await versioned.setMetadata({cacheControl,metadata:{...patched.metadata}});
    assertion='RESULT';
    if(!Array.isArray(updated)||updated.length!==2||updated[0]!==patched)return denied();
    assertion='TAKE';const observation=active.take();assertion='OBSERVATION';if(observation.metageneration!=='2'||observation.conditionalMetadataObserved||observation.ownershipCredit)return denied();active=null;
  }catch{primary=stage;}
  finally{
    try{if(active)active.close();}catch{if(!primary)primary='OBSERVER_CLOSE';}
    try{if(app)await apps.deleteApp(app);closed=apps.getApps().length===0;}catch{closed=false;}
  }
  if(primary||!closed||requests!==2||bytesSeen!==9)throw Error('P6_UPLOAD_OWNED_METHOD_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closed?'PASS':'FAILED')+'|ASSERTION_'+(primary==='CREATE'||primary==='METADATA'?assertion:'NONE'));
  return Object.freeze({methodCases:2,injectedReplies:2,streamBytes:9,appsRemaining:0,nativeQualified:false,
    storageOwnershipQualified:false,storageRuntimeQualified:false,executionReady:false});
}
