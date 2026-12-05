import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {qualifyUploadDeleteMethods} from '../tools/package6-upload-delete-sdk-qualifier.mjs';
class Timestamp{constructor(seconds,nanoseconds){Object.assign(this,{seconds,nanoseconds});}static fromDate(date){const value=+date,seconds=Math.floor(value/1000);return new Timestamp(seconds,(value-seconds*1000)*1000000);}}
function ports({cloneError=false,wrongMetadataMethod=false,wrongHeader=false,closeFailure=false,throwDeleteCallback=false,nativeHeaders=true,wrongReceiver=false,mutateRaw=()=>{}}={}){
  const entries=[];let lower=0,deleted=0,providerCalls=0,deliveryCalls=0;
  const apps={getApps:()=>entries,initializeApp:options=>{const app={options};entries.push(app);return app;},deleteApp:async()=>{deleted++;if(closeFailure)throw Error('private close failure');entries.splice(0);}};
  class Storage{
    constructor(){this.retryOptions={autoRetry:true};this.timeout=undefined;this.baseUrl='https://storage.googleapis.com/storage/v1';this.makeAuthenticatedRequest=()=>assert.fail('Unbound authentication must never run');}
    request(raw,callback){lower++;const {interceptors_,...projected}=raw;const headers={'User-Agent':'synthetic only','x-goog-api-client':'synthetic only'};if(wrongHeader)headers.Authorization='must deny';
      if(nativeHeaders){const token='01234567-89ab-4cde-8fab-0123456789ab';headers['x-goog-gcs-idempotency-token']=token;headers['x-goog-api-client']+=' gccl-invocation-id/'+token;}
      const request={...projected,uri:this.baseUrl+'/'+raw.uri,timeout:this.timeout,headers};mutateRaw(request);this.makeAuthenticatedRequest.call(wrongReceiver?{}:this,request,callback);}
  }
  class File{
    constructor(bucket,path,options){Object.assign(this,{bucket,storage:bucket.parent,name:path,baseUrl:'/o',id:encodeURIComponent(path),generation:Number(options.generation),instanceRetryValue:bucket.parent.retryOptions.autoRetry});}
    delete(options){return new Promise((resolve,reject)=>this.storage.request({method:'DELETE',uri:`b/${this.bucket.name}/o/${this.id}`,qs:{generation:this.generation,...options},interceptors_:[]},(error,body)=>{deliveryCalls++;if(throwDeleteCallback)throw Error('PRIVATE callback failure');return error?reject(error):resolve([body]);}));}
    getMetadata(){return new Promise((resolve,reject)=>this.storage.request({...(wrongMetadataMethod?{method:'GET'}:{}),uri:`b/${this.bucket.name}/o/${this.id}`,qs:{generation:this.generation},interceptors_:[]},(error,body)=>error?reject(cloneError?{code:error.code}:error):resolve([body])));}
  }
  const client=new Storage(),storage={getStorage:app=>{providerCalls++;return {app,bucket:name=>{const bucket={name,parent:client};bucket.file=(path,options)=>new File(bucket,path,options);return bucket;}};}};
  return {apps,storage,Timestamp,syntheticCredential:{unregistered:true},counts:()=>({lower,deleted,providerCalls,apps:entries.length}),deliveries:()=>deliveryCalls};
}
test('future delete qualifier models native request projection and exact error identity using four synthetic replies',async()=>{
  const p=ports(),result=await qualifyUploadDeleteMethods(p);assert.equal(result.methodCases,2);assert.equal(result.injectedDeleteReplies,2);assert.equal(result.injectedMetadata404s,2);assert.equal(result.executionReady,false);
  assert.deepEqual(p.counts(),{lower:4,deleted:1,providerCalls:1,apps:0});
});

test('retained Storage 8.4 header projection includes its generated idempotency token',async()=>{
  const p=ports({nativeHeaders:true});const result=await qualifyUploadDeleteMethods(p);
  assert.equal(result.methodCases,2);assert.deepEqual(p.counts(),{lower:4,deleted:1,providerCalls:1,apps:0});
});

test('pinned retained SDK text establishes third-header decoration before authentication without evaluating SDK code',()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/nodejs-common/';
  const inputs=[['service.js','901b2f6598ab87f00142786aaa4b8292f4b1d7365220f4d22019048327e14ef7'],['util.js','9d0a967f1676731e0b3d1b9c0affb2307256b3aac1f206d8e2cc846b30e5bc94']];
  const [service,util]=inputs.map(([name,sha256])=>{const bytes=fs.readFileSync(root+name);assert.equal(createHash('sha256').update(bytes).digest('hex'),sha256);return bytes.toString();});
  const decorate=service.indexOf('const { headers } = (0, util_js_1.decorateHeaders)(reqOpts.headers, {');
  assert.ok(decorate>0);assert.ok(service.indexOf('this.makeAuthenticatedRequest(reqOpts, callback);',decorate)>decorate);
  for(const text of ['crypto.randomUUID()',"sanitizedHeaders['User-Agent'] = userAgent;","sanitizedHeaders['x-goog-api-client'] = googAPIClient;",
    "sanitizedHeaders['x-goog-gcs-idempotency-token'] = idempotencyToken;",'gccl-invocation-id/${idempotencyToken}'])assert.ok(util.includes(text),text);
});

test('exact decorated headers reject absent extra malformed accessor and unassociated tokens without exposing values',async()=>{
  const rows=[
    ['HEADER_KEYS',raw=>{delete raw.headers['x-goog-gcs-idempotency-token'];}],
    ['HEADER_KEYS',raw=>{raw.headers.Authorization='PRIVATE';}],
    ['HEADER_KEYS',raw=>{raw.headers['X-Goog-Gcs-Idempotency-Token']=raw.headers['x-goog-gcs-idempotency-token'];}],
    ['HEADER_VALUE',raw=>{raw.headers['User-Agent']='PRIVATE\n';}],
    ['HEADER_TOKEN',raw=>{raw.headers['x-goog-gcs-idempotency-token']='PRIVATE';}],
    ['HEADER_TOKEN',raw=>{raw.headers['x-goog-gcs-idempotency-token']+='\n';}],
    ['HEADER_TOKEN',raw=>{raw.headers['x-goog-gcs-idempotency-token']='01234567-89ab-1cde-8fab-0123456789ab';}],
    ['HEADER_TOKEN',raw=>{Object.defineProperty(raw.headers,'x-goog-gcs-idempotency-token',{get(){throw Error('PRIVATE getter');}});}],
    ['HEADER_ASSOCIATION',raw=>{raw.headers['x-goog-api-client']='synthetic gccl-invocation-id/11234567-89ab-4cde-8fab-0123456789ab';}],
    ['HEADER_ASSOCIATION',raw=>{raw.headers['x-goog-api-client']+=' gccl-invocation-id/01234567-89ab-4cde-8fab-0123456789ab';}],
    ['HEADER_ASSOCIATION',raw=>{raw.headers['x-goog-api-client']='synthetic';}]
  ];
  for(const [code,mutateRaw]of rows){const p=ports({mutateRaw});await assert.rejects(qualifyUploadDeleteMethods(p),
    error=>error.message==='P6_UPLOAD_DELETE_PRIMARY_SOURCE_DELETE|CLOSURE_PASS|ASSERTION_'+code);
    assert.equal(p.counts().apps,0);assert.equal(p.counts().lower,1);}
});

test('request target keys versions and method remain independently denied before synthetic success',async()=>{
  const wrong=ports({wrongReceiver:true});await assert.rejects(qualifyUploadDeleteMethods(wrong),/ASSERTION_AUTH_CONTEXT$/);assert.equal(wrong.counts().apps,0);
  for(const [code,mutateRaw]of [
    ['REQUEST_KEYS',raw=>{raw.unexpected=true;}],
    ['REQUEST_TARGET',raw=>{raw.uri+='wrong';}],
    ['REQUEST_TARGET',raw=>{raw.timeout=5;}],
    ['REQUEST_TARGET',raw=>{raw.projectId='wrong';}],
    ['QUERY',raw=>{raw.qs.ifGenerationMatch++;}],
    ['QUERY',raw=>{raw.qs.ifMetagenerationMatch++;}],
    ['QUERY',raw=>{raw.qs.extra=true;}],
    ['METHOD',raw=>{raw.method='GET';}]
  ]){const p=ports({mutateRaw});await assert.rejects(qualifyUploadDeleteMethods(p),
    error=>error.message==='P6_UPLOAD_DELETE_PRIMARY_SOURCE_DELETE|CLOSURE_PASS|ASSERTION_'+code);assert.equal(p.counts().apps,0);}
});
test('wrong metadata seam cloned error and unexpected pre-auth headers fail with fixed diagnostics and close the app',async()=>{
  for(const options of [{cloneError:true},{wrongMetadataMethod:true},{wrongHeader:true}]){
    const p=ports(options);await assert.rejects(qualifyUploadDeleteMethods(p),error=>/^P6_UPLOAD_DELETE_PRIMARY_SOURCE_DELETE\|CLOSURE_PASS\|ASSERTION_/.test(error.message));assert.equal(p.counts().apps,0);assert.equal(p.counts().deleted,1);
  }
});
test('no credential refuses before app/provider work and app-close uncertainty remains separate',async()=>{
  const missing=ports();missing.syntheticCredential=null;await assert.rejects(qualifyUploadDeleteMethods(missing),/PRIMARY_INITIAL\|CLOSURE_PASS/);assert.equal(missing.counts().providerCalls,0);assert.equal(missing.counts().deleted,0);
  const failed=ports({closeFailure:true});await assert.rejects(qualifyUploadDeleteMethods(failed),/PRIMARY_NONE\|CLOSURE_FAILED/);assert.equal(failed.counts().deleted,1);
});
test('downstream callback throw is classified without delivering a second synthetic callback',async()=>{
  const p=ports({throwDeleteCallback:true});await assert.rejects(qualifyUploadDeleteMethods(p),/PRIMARY_SOURCE_DELETE\|CLOSURE_PASS\|ASSERTION_CALLBACK_DELIVERY/);
  assert.equal(p.deliveries(),1);assert.equal(p.counts().apps,0);
});
