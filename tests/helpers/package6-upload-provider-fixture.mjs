import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {uploadMutationFixture,uploadRewriteFixture} from './package6-upload-mutation-fixture.mjs';
import {createUploadFlowObjectLifecycle} from '../../tools/package6-upload-flow-runtime-object-lifecycle.mjs';
import {createUploadFlowRuntimeProviderBinding} from '../../tools/package6-upload-flow-runtime-provider-binding.mjs';
// Shared SDK-shaped memory ports, not real Storage/SDK or cleanup qualification.
export function uploadProviderFixture(hooks={}){
  const f=uploadMutationFixture(hooks.assembly?{plan:hooks.assembly.plan}:{}),rewrite=uploadRewriteFixture({plan:f.plan}),calls=[],rawStreams=[],nativeFiles=[],journal=[];
  let state='new',heldMetadata,providerBinding;const removed=new Set();
  class App{constructor(){this.options_={projectId:f.plan.project,storageBucket:f.plan.objects[0].bucket};}get options(){return {...this.options_};}}
  const app=new App();
  class Storage{constructor(){this.projectId=f.plan.project;this.retryOptions={autoRetry:false};}
    bucket(name){calls.push('storage.bucket');return new Bucket(this,name);}
    request(raw,callback){calls.push('storage.request');if(!hooks.allowCleanup)throw Error('UNEXPECTED_CLEANUP');
      const index=f.plan.objects.findIndex(row=>raw.uri===`b/${row.bucket}/o/${encodeURIComponent(row.path)}`);assert.notEqual(index,-1);const object=f.plan.objects[index];
      if(Object.hasOwn(raw,'method')){assert.equal(raw.method,'DELETE');const gen=index?456:123,meta=index?1:2;assert.deepEqual(raw.qs,{generation:gen,ifGenerationMatch:gen,ifMetagenerationMatch:meta});
        hooks.beforeDelete?.(object.path);assert.equal(removed.has(object.path),false);removed.add(object.path);return callback(null,{},{});}
      assert.equal(removed.has(object.path),true);return callback(Object.assign(Error('synthetic absent'),{code:404}));}}
  class Provider{constructor(){this.appInternal=app;this.storageClient=new Storage();}get app(){return this.appInternal;}
    bucket(name){calls.push('provider.bucket');return this.storageClient.bucket(name);}}
  class Bucket{constructor(parent,name){Object.assign(this,{parent,name});}
    file(name,options){calls.push('bucket.file');const value=new File(this,name,options);nativeFiles.push(value);hooks.file?.(value);return value;}
    request(raw,callback){calls.push('copy.request');assert.deepEqual(raw,rewrite.options);state='copied';return callback(null,rewrite.response);}}
  class Stream extends EventEmitter{constructor(){super();this.destroys=0;}destroy(){this.destroys++;if(hooks.destroyThrows)throw Error('secret destroy');
    if(!hooks.noDestroyClose)queueMicrotask(()=>this.emit('close'));return this;}}
  class Parent{request_(raw,callback){
    calls.push(raw.method==='POST'?'create.request':'metadata.request');
    if(raw.method==='POST'){state='created';return callback(null,f.create.response,{});}
    assert.deepEqual(raw,{...f.patch.request,uri:''});state='patched';return callback(null,f.patch.response,{});
  }}
  class File extends Parent{
    constructor(bucket,name,options){super();Object.assign(this,{bucket,storage:bucket.parent,name,baseUrl:'/o',id:encodeURIComponent(name)});
      if(options?.generation!==undefined)this.generation=Number(options.generation);}
    startSimpleUpload_(duplex,options){duplex._writable={};return this.request_({method:'POST',uri:f.create.request.uri,qs:f.create.request.qs,timeout:0,maxRetries:0,
      multipart:[{'Content-Type':'application/json',body:JSON.stringify(options.metadata)},{'Content-Type':'application/pdf',body:duplex._writable}],
      [Symbol.for('GCCL_GCS_CMD')]:undefined},duplex.complete);}
    save(bytes,options){calls.push('save');assert.deepEqual(bytes,Buffer.from(f.plan.expectedBytes.utf8));
      assert.deepEqual(options,{resumable:false,validation:false,preconditionOpts:{ifGenerationMatch:0},metadata:f.create.request.metadata});
      return new Promise((resolve,reject)=>this.startSimpleUpload_({_writable:null,complete:error=>error?reject(error):resolve(hooks.saveReturn)},options));}
    getMetadata(){calls.push('getMetadata');
      if(hooks.allowCleanup&&removed.has(this.name))return new Promise((resolve,reject)=>this.storage.request({uri:`b/${this.bucket.name}/o/${this.id}`,qs:{generation:this.generation},interceptors_:[]},(error,body)=>error?reject(error):resolve([body])));
      const resource=this.bucket.name===f.plan.objects[0].bucket?(state==='created'?f.create.response:f.patch.response):
        {...rewrite.response.resource,cacheControl:rewrite.options.json.cacheControl,metadata:rewrite.options.json.metadata};
      const result=[structuredClone(resource),{}];hooks.metadata?.(result);
      if(hooks.holdMetadata)return new Promise(resolve=>{heldMetadata=()=>resolve(result);});return Promise.resolve(result);}
    createReadStream(options){calls.push('createReadStream');assert.ok([8,31].includes(options.end));
      assert.deepEqual(options,{start:0,end:options.end,...(Object.hasOwn(options,'validation')?{validation:false}:{})});if(!Object.hasOwn(options,'validation'))assert.equal(options.end,8);
      const raw=new Stream();raw.externalData=()=>{};raw.on('data',raw.externalData);rawStreams.push(raw);
      if(!hooks.holdStream)queueMicrotask(()=>{const bytes=hooks.bytes??Buffer.from(f.plan.expectedBytes.utf8);raw.emit('data',bytes);raw.emit('end');if(!hooks.noClose)raw.emit('close');});
      return raw;}
    setMetadata(body){calls.push('setMetadata');return new Promise((resolve,reject)=>this.request_({method:'PATCH',uri:'',qs:{generation:this.generation},json:body},
      (error,response)=>error?reject(error):resolve([response,{}])));}
    copy(target,options){calls.push('copy');assert.ok(target instanceof File);assert.notEqual(target,this);assert.equal(target.bucket.name,f.plan.objects[1].bucket);
      return new Promise((resolve,reject)=>this.bucket.request({method:'POST',uri:rewrite.options.uri,qs:{sourceGeneration:this.generation,ifGenerationMatch:options.preconditionOpts.ifGenerationMatch},
        json:{contentType:options.contentType,cacheControl:options.cacheControl,metadata:options.metadata},headers:{}},
        (error,response)=>error?reject(error):resolve([target,response])));}
    delete(options){calls.push('delete');if(!hooks.allowCleanup)throw Error('UNEXPECTED_DELETE');return new Promise((resolve,reject)=>this.storage.request({method:'DELETE',uri:`b/${this.bucket.name}/o/${this.id}`,qs:{generation:this.generation,...options},interceptors_:[]},(error,body)=>error?reject(error):resolve([body])));}
  }
  const provider=new Provider(),lifecycle=hooks.assembly?null:createUploadFlowObjectLifecycle({plan:f.plan,assertOpen:()=>{},journal:line=>{journal.push(JSON.parse(line));return true;}});
  const assembly=hooks.assembly??Object.freeze({plan:f.plan,createSourceObject:(...args)=>lifecycle.create(...args),patchSourceObject:(...args)=>lifecycle.metadata(...args),
    copySourceObject:(...args)=>lifecycle.copy(...args),witnessedCopyReceipt:()=>lifecycle.receipt()});
  const methods={providerBucket:Provider.prototype.bucket,storageBucket:Storage.prototype.bucket,bucketFile:Bucket.prototype.file,bucketRequest:Bucket.prototype.request,
    fileRequest:Parent.prototype.request_,fileStart:File.prototype.startSimpleUpload_,fileSave:File.prototype.save,fileGetMetadata:File.prototype.getMetadata,
    fileCreateReadStream:File.prototype.createReadStream,fileSetMetadata:File.prototype.setMetadata,fileCopy:File.prototype.copy,fileDelete:File.prototype.delete,storageRequest:Storage.prototype.request};
  const options={assembly,app,provider,FileType:File,StorageType:Storage,methods};
  return {...f,rewrite,calls,rawStreams,nativeFiles,journal,options,lifecycle,app,provider,methods,removed,
    bind:()=>providerBinding=createUploadFlowRuntimeProviderBinding(options),binding:()=>providerBinding,
    completeMetadata:()=>heldMetadata(),source:()=>providerBinding.getStorage(app).bucket(f.plan.objects[0].bucket).file(f.plan.objects[0].path),
    target:()=>providerBinding.getStorage(app).bucket(f.plan.objects[1].bucket).file(f.plan.objects[1].path),
    copyOptions:()=>({preconditionOpts:{ifSourceGenerationMatch:123,ifGenerationMatch:0},...structuredClone(rewrite.options.json)})};
}
