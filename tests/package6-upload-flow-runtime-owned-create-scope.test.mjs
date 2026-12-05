import test from 'node:test';
import assert from 'node:assert/strict';
import {uploadMutationFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {bindUploadFlowOwnedCreateScope,inspectUploadOwnedStreamSource} from '../tools/package6-upload-flow-runtime-owned-create-scope.mjs';
function fixture(hooks={}){
  const f=uploadMutationFixture(),storage={},bucket={parent:storage,name:f.plan.objects[0].bucket},stream={},dup={_writable:null};let calls=0;
  class Parent {request_(raw,cb){calls++;return hooks.request?hooks.request(raw,cb):cb(null,f.create.response,{});}}
  class File extends Parent {startSimpleUpload_(d,options){
    assert.equal(this,file);assert.equal(options,settings);if(hooks.start)return hooks.start(d,options);
    d._writable=stream;return this.request_(raw,callback);
  }}
  const file=new File(),settings={resumable:false},raw={method:f.create.request.method,uri:f.create.request.uri,qs:f.create.request.qs,timeout:0,maxRetries:0,
    multipart:[{'Content-Type':'application/json',body:JSON.stringify(f.create.request.metadata)},{'Content-Type':'application/pdf',body:stream}],[Symbol.for('GCCL_GCS_CMD')]:undefined};
  Object.assign(file,{bucket,storage,name:f.plan.objects[0].path,id:encodeURIComponent(f.plan.objects[0].path),baseUrl:'/o',generation:0});
  let callback=()=>{},scope;const events=[];
  const options={plan:f.plan,file,FileType:File,bucket,storage,expectedRequest:Parent.prototype.request_,expectedStart:File.prototype.startSimpleUpload_,journal:line=>{events.push(JSON.parse(line));return hooks.journal?.(line)??true;}};
  return {...f,File,file,stream,dup,raw,options,events,calls:()=>calls,bind:()=>scope=bindUploadFlowOwnedCreateScope(options),
    run:cb=>{callback=cb;return file.startSimpleUpload_(dup,settings);},scope:()=>scope};
}
test('retained source confirms independent writable field and drift is denied without SDK import',()=>{
  const contract=inspectUploadOwnedStreamSource();assert.equal(contract.bytes,5983);assert.equal(contract.contentProvenance,false);
  assert.throws(()=>inspectUploadOwnedStreamSource(()=>Buffer.from('other')));
});
test('owned start frame independently captures stream before request and restores only owned methods',()=>{
  const f=fixture(),scope=f.bind();assert.equal(f.calls(),0);let delivered=0;
  f.run(e=>{assert.equal(e,null);delivered++;});assert.equal(f.calls(),1);assert.equal(delivered,1);assert.equal(scope.diagnostic().streamCaptured,true);
  const receipt=scope.take();assert.equal(receipt.ownershipCredit,false);assert.equal(Object.hasOwn(f.file,'request_'),false);assert.equal(Object.hasOwn(f.file,'startSimpleUpload_'),false);
});
test('unframed request substituted request stream and prebound frame cannot dispatch',()=>{
  for(const mode of ['request','stream','frame']){
    const f=fixture(),scope=f.bind();if(mode==='stream')f.raw.multipart[1].body={};if(mode==='frame')f.dup._writable={};
    assert.throws(()=>mode==='request'?f.file.request_(f.raw,()=>{}):f.run(()=>{}));assert.equal(f.calls(),0);assert.throws(()=>scope.take());scope.close();
  }
});
test('journal stream replacement or close prevents dispatch after writable capture',()=>{
  for(const mode of ['stream','close']){
    let scope;const f=fixture({journal:()=>{if(mode==='stream')f.dup._writable={};else scope.close();return true;}});scope=f.bind();
    assert.throws(()=>f.run(()=>{}));assert.equal(f.calls(),0);assert.throws(()=>scope.take());try{scope.close();}catch{}
  }
});
test('second start and foreign lifecycle override never gain receipt or get overwritten',()=>{
  const f=fixture(),scope=f.bind();f.run(e=>assert.equal(e,null));assert.throws(()=>f.run(()=>{}));assert.equal(f.calls(),1);assert.throws(()=>scope.take());scope.close();
  const g=fixture(),other=g.bind(),foreign=()=>{};Object.defineProperty(g.file,'startSimpleUpload_',{value:foreign,configurable:true});
  assert.throws(()=>other.close());assert.equal(g.file.startSimpleUpload_,foreign);assert.equal(g.calls(),0);
});
test('writable accessor uncertainty is sticky even if the original stream is later restored',()=>{
  const f=fixture(),scope=f.bind();f.run(e=>assert.equal(e,null));let touches=0;
  Object.defineProperty(f.dup,'_writable',{configurable:true,get(){touches++;return f.stream;}});
  assert.throws(()=>scope.take());assert.equal(touches,0);assert.equal(scope.diagnostic().unsafe,true);
  Object.defineProperty(f.dup,'_writable',{configurable:true,writable:true,value:f.stream});
  assert.throws(()=>scope.take());scope.close();
});
