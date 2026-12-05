import test from 'node:test';
import assert from 'node:assert/strict';
import {uploadMutationFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {prepareUploadOwnedDeleteRequests} from '../tools/package6-upload-flow-runtime-delete-contract.mjs';
import {bindUploadFlowOwnedDelete} from '../tools/package6-upload-flow-runtime-owned-delete.mjs';
function fixture(hooks={}){
  const {plan}=uploadMutationFixture(),rows=plan.objects.map((row,index)=>({...row,generation:index?'456':'123',metageneration:index?'1':'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256}));
  const candidate=prepareUploadOwnedDeleteRequests(plan,rows);let exists=true,calls=0,metadataCalls=0,completion;
  class Storage{request(raw,callback){if(!Object.hasOwn(raw,'method')){if(exists)return callback(null,{});return callback(Object.assign(Error('synthetic not found'),{code:404}));}
    calls++;const {interceptors_,projectId,...projected}=raw;assert.deepEqual(projected,candidate.requests[0].request);completion=callback;if(hooks.request)return hooks.request(raw,callback);exists=false;return callback(null,{});}}
  const storage=new Storage();storage.retryOptions={autoRetry:false};const bucket={name:plan.objects[0].bucket,parent:storage};
  class File{
    delete(options){return new Promise((resolve,reject)=>{if(hooks.options)hooks.options(options);const raw={...candidate.requests[0].request,qs:{generation:this.generation,...options},interceptors_:[]};hooks.raw?.(raw);storage.request(raw,(error,response)=>error?reject(error):resolve([response]));});}
    getMetadata(){metadataCalls++;if(hooks.metadata)return hooks.metadata();return new Promise((resolve,reject)=>storage.request({uri:candidate.requests[0].request.uri,qs:{generation:this.generation},interceptors_:[]},(error,body)=>error?reject(error):resolve([body])));}
  }
  const file=new File();Object.assign(file,{bucket,storage,name:rows[0].path,baseUrl:'/o',id:encodeURIComponent(rows[0].path),generation:123});
  const options={candidate,index:0,file,FileType:File,bucket,storage,StorageType:Storage,expectedDelete:File.prototype.delete,
    expectedRequest:Storage.prototype.request,expectedGetMetadata:File.prototype.getMetadata,assertOpen:()=>{}};
  return {candidate,storage,file,options,bind:()=>bindUploadFlowOwnedDelete(options),calls:()=>calls,metadataCalls:()=>metadataCalls,complete:(...args)=>completion(...args)};
}
test('exact conditional owned delete requires independent version absence and restores only owned transport',async()=>{
  const f=fixture(),binding=f.bind();assert.equal(f.calls(),0);const result=await binding.remove();
  assert.equal(result.versionAbsent,true);assert.equal(result.executionReady,false);assert.equal(result.ownershipCredit,false);
  assert.equal(f.calls(),1);assert.equal(f.metadataCalls(),1);assert.equal(Object.hasOwn(f.storage,'request'),false);
  await assert.rejects(binding.remove());assert.equal(f.calls(),1);binding.close();
});
test('wrong generation methods storage identity retry state and unminted candidate deny before dispatch',()=>{
  for(const change of [f=>f.file.generation=124,f=>f.storage.retryOptions.autoRetry=true,f=>f.options.StorageType=class Other{},f=>f.options.bucket={},f=>f.options.expectedDelete=()=>{},
    f=>f.options.candidate={...f.candidate},f=>Object.defineProperty(f.file,'getMetadata',{value:()=>{}})]){
    const f=fixture();change(f);assert.throws(f.bind);assert.equal(f.calls(),0);assert.equal(Object.hasOwn(f.storage,'request'),false);
  }
});
test('mutated original conditions ignoreNotFound and retry drift cannot dispatch',async()=>{
  for(const change of [options=>delete options.ifMetagenerationMatch,options=>options.ignoreNotFound=true,options=>options.ifGenerationMatch=124]){
    const f=fixture({options:change}),binding=f.bind();await assert.rejects(binding.remove());assert.equal(f.calls(),0);assert.equal(Object.hasOwn(f.storage,'request'),false);
  }
  const f=fixture(),binding=f.bind();f.storage.retryOptions.autoRetry=true;await assert.rejects(binding.remove());assert.equal(f.calls(),0);
});
test('successful DELETE response is not absence proof; wrong or accessor error codes fail closed',async()=>{
  for(const metadata of [()=>Promise.resolve([{}]),()=>Promise.reject({code:403}),()=>Promise.reject(Object.defineProperty({},'code',{get(){assert.fail('getter must not run');}}))]){
    const f=fixture({metadata}),binding=f.bind();await assert.rejects(binding.remove());assert.equal(f.calls(),1);assert.equal(binding.diagnostic().versionAbsent,false);assert.equal(Object.hasOwn(f.storage,'request'),false);
  }
});
test('close while request is pending preserves uncertainty but late callback settles rejection',async()=>{
  const f=fixture({request:()=>{}}),binding=f.bind(),pending=binding.remove();assert.equal(f.calls(),1);
  assert.throws(()=>binding.close());f.complete(null,{});await assert.rejects(pending);
  assert.equal(binding.diagnostic().pending,false);assert.equal(binding.diagnostic().unsafe,true);assert.equal(f.metadataCalls(),0);assert.equal(Object.hasOwn(f.storage,'request'),false);
});
test('foreign transport replacement is preserved and denies false cleanup confirmation',async()=>{
  const foreign=()=>{},f=fixture({request:(_raw,callback)=>{Object.defineProperty(f.storage,'request',{configurable:true,value:foreign});callback(null,{});}}),binding=f.bind();
  await assert.rejects(binding.remove());assert.equal(f.storage.request,foreign);assert.equal(binding.diagnostic().versionAbsent,false);assert.equal(f.metadataCalls(),0);
});
test('foreign transport installed during post-delete absence lookup cannot supply trusted404',async()=>{
  let release;const foreign=()=>{},f=fixture({metadata:()=>new Promise((_resolve,reject)=>{release=()=>reject({code:404});})}),binding=f.bind(),pending=binding.remove();
  await Promise.resolve();assert.equal(f.metadataCalls(),1);Object.defineProperty(f.storage,'request',{configurable:true,value:foreign});release();
  await assert.rejects(pending);assert.equal(f.storage.request,foreign);assert.equal(binding.diagnostic().versionAbsent,false);
});
test('native bookkeeping permits only empty interceptors and the exact optional project',async()=>{
  const good=fixture({raw:raw=>raw.projectId='pal-safety-hub-staging'});assert.equal((await good.bind().remove()).versionAbsent,true);
  for(const change of [raw=>delete raw.interceptors_,raw=>raw.interceptors_.push(()=>{}),raw=>raw.projectId='other',raw=>raw.headers={},raw=>raw.body={}]){
    const f=fixture({raw:change}),binding=f.bind();await assert.rejects(binding.remove());assert.equal(f.calls(),0);assert.equal(Object.hasOwn(f.storage,'request'),false);
  }
});
test('transient foreign absence provider cannot bypass the captured metadata dispatch and response identity',async()=>{
  let f;f=fixture({metadata:()=>{const owned=Object.getOwnPropertyDescriptor(f.storage,'request');Object.defineProperty(f.storage,'request',{configurable:true,value:()=>{}});
    const failure=Promise.reject({code:404});Object.defineProperty(f.storage,'request',owned);return failure;}});
  const binding=f.bind();await assert.rejects(binding.remove());assert.equal(binding.diagnostic().metadataRequests,0);assert.equal(binding.diagnostic().versionAbsent,false);assert.equal(Object.hasOwn(f.storage,'request'),false);
});
