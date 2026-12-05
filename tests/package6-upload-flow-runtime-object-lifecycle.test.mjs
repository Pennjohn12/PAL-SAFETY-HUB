import test from 'node:test';
import assert from 'node:assert/strict';
import {uploadMutationFixture,uploadRewriteFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {createUploadFlowObjectLifecycle} from '../tools/package6-upload-flow-runtime-object-lifecycle.mjs';
function fixture({heldCopy=false,journalHook=()=>true}={}){
  const f=uploadMutationFixture(),rewrite=uploadRewriteFixture(),journal=[];let calls=0,complete,controller;
  const storage={},bucket=new(class Bucket{request(raw,callback){calls++;assert.deepEqual(raw,rewrite.options);complete=callback;if(!heldCopy)return callback(null,rewrite.response);}})();
  Object.assign(bucket,{parent:storage,name:f.plan.objects[0].bucket});const expectedRequest=Object.getPrototypeOf(bucket).request;
  class Parent{request_(raw,callback){calls++;return callback(null,raw.method==='POST'?f.create.response:f.patch.response,{});}}
  class File extends Parent{startSimpleUpload_(duplex){duplex._writable={};return this.request_({method:'POST',uri:f.create.request.uri,qs:f.create.request.qs,timeout:0,maxRetries:0,
    multipart:[{'Content-Type':'application/json',body:JSON.stringify(f.create.request.metadata)},{'Content-Type':'application/pdf',body:duplex._writable}],[Symbol.for('GCCL_GCS_CMD')]:undefined},duplex.complete);}}
  const file=generation=>Object.assign(new File(),{bucket,storage,name:f.plan.objects[0].path,baseUrl:'/o',id:encodeURIComponent(f.plan.objects[0].path),generation});
  const initial=file(0),versioned=file(123);
  controller=createUploadFlowObjectLifecycle({plan:f.plan,assertOpen:()=>{},journal:line=>{journal.push(JSON.parse(line));return journalHook(controller,line);}});
  const create=()=>controller.create({file:initial,FileType:File,bucket,storage,expectedRequest:Parent.prototype.request_,expectedStart:File.prototype.startSimpleUpload_},
    ()=>new Promise((resolve,reject)=>initial.startSimpleUpload_({_writable:null,complete:error=>error?reject(error):resolve()})));
  const metadata=()=>controller.metadata({file:versioned,FileType:File,bucket,storage,expectedRequest:Parent.prototype.request_},
    ()=>new Promise((resolve,reject)=>versioned.request_({...f.patch.request,uri:''},error=>error?reject(error):resolve())));
  const copy=()=>controller.copy({file:versioned,FileType:File,bucket,storage,expectedRequest},
    ()=>new Promise((resolve,reject)=>bucket.request(rewrite.options,error=>error?reject(error):resolve())));
  return {...f,responses:{create:f.create.response,metadata:f.patch.response},controller,journal,initial,versioned,bucket,create,metadata,copy,calls:()=>calls,complete:(...args)=>complete(...args),rewrite};
}
test('ordered lifecycle binds all three observed mutations to one journal without granting cleanup authority',async()=>{
  const f=fixture();await f.create();await f.metadata();await f.copy();assert.equal(f.calls(),3);assert.equal(f.journal.length,6);
  assert.equal(f.controller.receipt().destination.generation,'456');assert.equal(f.controller.diagnostic().ownershipCredit,false);
  assert.equal(Object.hasOwn(f.bucket,'request'),false);f.controller.close();assert.throws(()=>f.controller.receipt());
});
test('close during pending copy settles a late first completion as failure instead of leaving the operation hung',async()=>{
  const f=fixture({heldCopy:true});await f.create();await f.metadata();const pending=f.copy();assert.equal(f.calls(),3);
  assert.throws(()=>f.controller.close());assert.equal(Object.hasOwn(f.bucket,'request'),false);
  f.complete(null,f.rewrite.response);await assert.rejects(pending);assert.equal(f.controller.diagnostic().busy,false);
  assert.equal(f.controller.diagnostic().unsafe,true);assert.throws(()=>f.controller.receipt());assert.equal(f.calls(),3);
});
test('late duplicate completion poisons a previously captured receipt rather than discarding its observer history',async()=>{
  const f=fixture();await f.create();await f.metadata();await f.copy();assert.equal(f.controller.receipt().request,1);
  f.complete(null,f.rewrite.response);assert.equal(f.controller.diagnostic().unsafe,true);assert.throws(()=>f.controller.receipt());assert.equal(f.calls(),3);f.controller.close();
});
test('journal failure and journal close reentry refuse dispatch and restore owned source hooks',async()=>{
  for(const mode of ['fail','close']){
    const f=fixture({journalHook:controller=>{if(mode==='close')controller.close();return false;}});
    await assert.rejects(f.create());assert.equal(f.calls(),0);assert.equal(Object.hasOwn(f.initial,'request_'),false);assert.equal(Object.hasOwn(f.initial,'startSimpleUpload_'),false);
    await assert.rejects(f.create());assert.throws(()=>f.controller.receipt());
  }
});
test('missing or malformed writing responses cannot advance phase or produce a copy receipt',async()=>{
  for(const mode of ['missing','malformed','metadata']){
    const f=fixture();if(mode==='missing')delete f.responses.create.generation;else if(mode==='malformed')f.responses.create.metageneration='0';else f.responses.metadata.generation='999';
    if(mode==='metadata'){await f.create();await assert.rejects(f.metadata());assert.equal(f.calls(),2);}
    else{await assert.rejects(f.create());assert.equal(f.calls(),1);}
    assert.equal(f.controller.diagnostic().unsafe,true);assert.throws(()=>f.controller.receipt());f.controller.close();
  }
});
