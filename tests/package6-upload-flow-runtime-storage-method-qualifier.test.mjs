import test from 'node:test';
import assert from 'node:assert/strict';
import {qualifyUploadCopyMethod} from '../tools/package6-upload-flow-runtime-storage-method-qualifier.mjs';
class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(date){const millis=+date,seconds=Math.floor(millis/1000);return new Timestamp(seconds,(millis-seconds*1000)*1000000);}}
function fixture({wrongApp=false,wrongGeneration=false,returnDrift=false,closeFails=false,dropPrecondition=false}={}){
  const live=[];let app,copies=0,deleted=0;
  const apps={getApps:()=>live,initializeApp:(options,name)=>{app={options,name};live.push(app);return app;},deleteApp:async value=>{assert.equal(value,app);deleted++;if(closeFails)throw Error('PRIVATE');live.length=0;}};
  const storage={getStorage:provided=>({app:wrongApp?{}:provided,bucket:name=>{
    const bucket={name,request:()=>assert.fail('Unreplaced request must never dispatch')};
    bucket.file=(path,options)=>({name:path,generation:wrongGeneration?'123':Number(options?.generation),async copy(target,settings){
      copies++;const request={method:'POST',uri:`/o/${encodeURIComponent(path)}/rewriteTo/b/pal-p6-synthetic-upload-scan/o/${encodeURIComponent(target.name)}`,
        qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:settings.contentType,cacheControl:settings.cacheControl,metadata:settings.metadata},headers:{}};
      if(dropPrecondition)delete request.qs.ifGenerationMatch;
      return new Promise((resolve,reject)=>bucket.request(request,(error,response)=>error?reject(error):resolve(returnDrift?[target]:[target,response])));
    }});return bucket;
  }})};
  return {options:{apps,storage,Timestamp,syntheticCredential:{synthetic:'unregistered'}},counts:()=>({copies,deleted,live:live.length})};
}
test('prepared qualifier composes witness/readback with synthetic SDK-shaped ports and scopes its claims',async()=>{
  const f=fixture(),result=await qualifyUploadCopyMethod(f.options);
  assert.deepEqual(f.counts(),{copies:2,deleted:1,live:0});assert.equal(result.continuationDenials,1);assert.equal(result.storageOwnershipQualified,false);assert.equal(result.storageRuntimeQualified,false);assert.equal(result.executionReady,false);
});
test('wrong app/generation, request or return shape fails fixed stage and closes synthetic app',async()=>{
  for(const [options,stage]of [[{wrongApp:true},'PROVIDERS'],[{wrongGeneration:true},'PROVIDERS'],[{dropPrecondition:true},'COPY_SUCCESS'],[{returnDrift:true},'COPY_SUCCESS']]){
    const f=fixture(options);await assert.rejects(qualifyUploadCopyMethod(f.options),error=>error.message==='P6_UPLOAD_COPY_METHOD_PRIMARY_'+stage+'|CLOSURE_PASS');assert.equal(f.counts().deleted,1);assert.equal(f.counts().live,0);
  }
});
test('primary and closure failures remain separate and no credential/provider is needed for initial refusal',async()=>{
  const f=fixture({returnDrift:true,closeFails:true});await assert.rejects(qualifyUploadCopyMethod(f.options),/PRIMARY_COPY_SUCCESS\|CLOSURE_FAILED/);
  const missing=fixture();missing.options.syntheticCredential=null;await assert.rejects(qualifyUploadCopyMethod(missing.options),/PRIMARY_INITIAL\|CLOSURE_PASS/);assert.equal(missing.counts().copies,0);assert.equal(missing.counts().deleted,0);
});
