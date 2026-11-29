import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {qualifyUploadOwnedMethods} from '../tools/package6-upload-flow-runtime-owned-method-qualifier.mjs';
class Timestamp{constructor(seconds,nanoseconds){Object.assign(this,{seconds,nanoseconds});}static fromDate(d){const seconds=Math.floor(+d/1000);return new Timestamp(seconds,(+d-seconds*1000)*1000000);}}
function fixture(fault){
  const list=[],syntheticCredential={},calls={providers:0,close:0,requests:0};
  // Retained File.request delegates to Bucket.request with the File receiver;
  // inherited ServiceObject.request then calls that File's request_ observer.
  class Parent{
    request(raw,cb){return this.request_(raw,cb);}
    request_(raw,cb){calls.requests++;const uri=raw.uri.startsWith('http')?raw.uri:[this.baseUrl,this.id||'',raw.uri].filter(Boolean).map(s=>s.replace(/^\/*|\/*$/g,'')).join('/');return this.parent.request({...raw,uri},cb);}
  }
  class ModelFile extends Parent{
    constructor(bucket,name,generation){super();Object.assign(this,{parent:bucket,bucket,storage:bucket.parent,name,generation:Number(generation),baseUrl:'/o',id:encodeURIComponent(name)});}
    request(raw,cb){return this.parent.request.call(this,raw,cb);}
    startSimpleUpload_(dup,options){
      const bytes=fault==='bytes'?Buffer.from('other'):this.savedBytes;dup._writable=Readable.from([bytes]);
      this.request({method:'POST',uri:`https://storage.googleapis.com/upload/storage/v1/b/${this.bucket.name}/o`,
        qs:{uploadType:'multipart',name:this.name,ifGenerationMatch:0},timeout:0,maxRetries:0,
        multipart:[{'Content-Type':'application/json',body:JSON.stringify(options.metadata)},{'Content-Type':options.metadata.contentType,body:dup._writable}],
        [Symbol.for('GCCL_GCS_CMD')]:undefined},this.completion);
    }
    save(bytes,options){this.savedBytes=bytes;return new Promise((resolve,reject)=>{this.completion=(e)=>e?reject(e):resolve(fault==='save-receipt'?{}:undefined);this.startSimpleUpload_({_writable:null},options);});}
    setMetadata(body){
      if(fault==='metadata-save')return Promise.reject(Error('PRIVATE_PROVIDER_ERROR'));
      return new Promise((resolve,reject)=>{
        const callback=(e,b,r)=>e?reject(e):resolve(fault==='metadata-result'?{}:[b,r]);
        if(fault==='metadata-take')return this.storage.request({method:'PATCH',uri:`b/${this.bucket.name}/o/${this.id}`},callback);
        return this.request_({method:'PATCH',uri:'',qs:{generation:this.generation},json:body},callback);
      });
    }
  }
  const apps={getApps:()=>list,initializeApp:(options,name)=>{const app={options,name};list.push(app);return app;},deleteApp:async()=>{calls.close++;if(fault==='close')throw Error('PRIVATE');list.length=0;}};
  class ModelBucket extends Parent{
    constructor(parent,name){super();Object.assign(this,{parent,name,baseUrl:'/b',id:name});}
    request(raw,callback){if(fault==='create-take'&&this.bucket)return this.storage.request(raw,callback);return super.request(raw,callback);}
    file(path,options){
      const metadata=String(options.generation)==='123';
      if(fault===(metadata?'metadata-instance':'create-instance'))return null;
      return new ModelFile(this,path,fault===(metadata?'metadata-bind':'create-bind')?124:options.generation);
    }
  }
  const storage={getStorage:app=>{calls.providers++;const transport={request(){throw Error('Unintercepted synthetic transport');}},provider={app:fault==='app'?{}:app,bucket:name=>new ModelBucket(transport,name)};return provider;}};
  return {calls,list,options:{apps,storage,Timestamp,syntheticCredential}};
}
test('owned method source qualifier composes stream capture raw creation and metadata with synthetic SDK-shaped ports only',async()=>{
  const f=fixture(),result=await qualifyUploadOwnedMethods(f.options);assert.equal(result.methodCases,2);assert.equal(result.injectedReplies,2);assert.equal(result.streamBytes,9);
  assert.equal(result.storageRuntimeQualified,false);assert.equal(result.executionReady,false);assert.equal(f.calls.close,1);assert.equal(f.list.length,0);
});
test('method qualifier fixed stage and independent closure distinguish wrong app bytes fabricated save result and shutdown failure',async()=>{
  for(const fault of ['app','bytes','save-receipt','close']){
    const f=fixture(fault);const stage=fault==='app'?'PROVIDER':fault==='close'?'NONE':'CREATE',closure=fault==='close'?'FAILED':'PASS';
    const assertion=fault==='bytes'?'SAVE':fault==='save-receipt'?'RESULT':'NONE';
    await assert.rejects(qualifyUploadOwnedMethods(f.options),new RegExp('^Error: P6_UPLOAD_OWNED_METHOD_PRIMARY_'+stage+'\\|CLOSURE_'+closure+'\\|ASSERTION_'+assertion+'$'));
    assert.equal(f.calls.close,1);if(fault!=='close')assert.equal(f.list.length,0);
  }
});
test('faithful inherited dispatch reports each reachable create/metadata diagnostic boundary and closes the app',async()=>{
  for(const [fault,stage,assertion]of [['create-instance','CREATE','INSTANCE'],['create-bind','CREATE','BIND'],['create-take','CREATE','TAKE'],
    ['metadata-instance','METADATA','INSTANCE'],['metadata-bind','METADATA','BIND'],['metadata-save','METADATA','SAVE'],['metadata-result','METADATA','RESULT'],['metadata-take','METADATA','TAKE']]){
    const f=fixture(fault);await assert.rejects(qualifyUploadOwnedMethods(f.options),new RegExp('^Error: P6_UPLOAD_OWNED_METHOD_PRIMARY_'+stage+'\\|CLOSURE_PASS\\|ASSERTION_'+assertion+'$'));
    assert.equal(f.calls.close,1);assert.equal(f.list.length,0);
  }
});
