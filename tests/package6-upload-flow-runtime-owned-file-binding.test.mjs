import test from 'node:test';
import assert from 'node:assert/strict';
import {uploadMutationFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {bindUploadFlowOwnedFileRequests} from '../tools/package6-upload-flow-runtime-owned-file-binding.mjs';
function fixture(kind='create',hooks={}){
  const f=uploadMutationFixture(),storage={},bucket={name:f.plan.objects[0].bucket,parent:storage},stream={};let calls=0,complete;
  class ServiceObject {request_(raw,callback){calls++;complete=callback;assert.equal(this,file);return hooks.request?hooks.request(raw,callback):callback(null,kind==='create'?f.create.response:f.patch.response,transport);}}
  class File extends ServiceObject {}
  const file=new File(),transport={},handle={};
  Object.assign(file,{bucket,storage,name:f.plan.objects[0].path,baseUrl:'/o',id:encodeURIComponent(f.plan.objects[0].path),generation:kind==='create'?0:123});
  const raw=kind==='metadata'?{...f.patch.request,uri:''}:{method:'POST',uri:f.create.request.uri,qs:{...f.create.request.qs},timeout:0,maxRetries:0,
    multipart:[{'Content-Type':'application/json',body:JSON.stringify(f.create.request.metadata)},{'Content-Type':'application/pdf',body:stream}],[Symbol.for('GCCL_GCS_CMD')]:undefined};
  const events=[],options={plan:f.plan,kind,file,FileType:File,bucket,storage,expectedRequest:ServiceObject.prototype.request_,stream,before:f.patch.before,
    journal:line=>{events.push(JSON.parse(line));return hooks.journal?.(line)??true;}};
  return {...f,file,File,ServiceObject,storage,bucket,stream,raw,transport,handle,events,options,bind:()=>bindUploadFlowOwnedFileRequests(options),calls:()=>calls,complete:(...args)=>complete(...args)};
}
test('only exact owned instances are bound and create metadata callbacks preserve original receiver and return',()=>{
  for(const kind of ['create','metadata']){
    const f=fixture(kind,{request:(raw,callback)=>{assert.equal(raw,f.raw);callback(null,kind==='create'?f.create.response:f.patch.response,f.transport);return f.handle;}});
    const original=f.ServiceObject.prototype.request_,binding=f.bind();assert.equal(f.calls(),0);assert.equal(f.ServiceObject.prototype.request_,original);
    assert.equal(f.file.request_(f.raw,(e,b,r)=>{assert.equal(e,null);assert.equal(b,kind==='create'?f.create.response:f.patch.response);assert.equal(r,f.transport);}),f.handle);
    const observed=binding.take();assert.equal(observed.ownershipCredit,false);assert.equal(f.calls(),1);assert.equal(Object.hasOwn(f.file,'request_'),false);
    assert.equal(f.file.request_,original);assert.equal(binding.diagnostic().nativeQualified,false);binding.close();
  }
});
test('wrong constructor method app bucket generation or prior override refuses before installation and dispatch',()=>{
  for(const change of [f=>f.options.FileType=class Other{},f=>f.options.expectedRequest=()=>{},f=>f.options.storage={},f=>f.options.bucket={},
    f=>f.bucket.parent={},f=>f.bucket.name='other',f=>f.file.name+='other',f=>f.file.generation=124,
    f=>Object.defineProperty(f.file,'request_',{value:()=>{}})]){
    const f=fixture();change(f);assert.throws(()=>f.bind());assert.equal(f.calls(),0);
  }
});
test('journal reentry close or file identity drift cannot dispatch after admission',()=>{
  for(const mode of ['close','file','prototype']){
    let binding;const f=fixture('create',{journal:()=>{
      if(mode==='close')binding.close();if(mode==='file')f.file.generation=999;if(mode==='prototype')f.ServiceObject.prototype.request_=()=>{};return true;}});
    binding=f.bind();assert.throws(()=>f.file.request_(f.raw,()=>{}));assert.equal(f.calls(),0);assert.equal(binding.diagnostic().unsafe,true);
    try{binding.close();}catch{}
  }
});
test('foreign replacement is preserved and blocks observation instead of being overwritten on close',()=>{
  const f=fixture(),binding=f.bind(),foreign=()=>{};
  Object.defineProperty(f.file,'request_',{value:foreign,configurable:true});
  assert.throws(()=>binding.take());assert.throws(()=>binding.close());assert.equal(f.file.request_,foreign);assert.equal(f.calls(),0);
});
test('misbound receiver and late completion after close never deliver or supply a receipt',()=>{
  const f=fixture(),binding=f.bind(),method=f.file.request_;
  assert.throws(()=>method.call({},f.raw,()=>{}));assert.equal(f.calls(),0);assert.throws(()=>binding.take());binding.close();
  const g=fixture('metadata',{request:()=>g.handle}),pending=g.bind();let delivered=0;
  g.file.request_(g.raw,()=>delivered++);assert.equal(g.calls(),1);assert.throws(()=>pending.close());
  assert.equal(Object.hasOwn(g.file,'request_'),false);g.complete(null,g.patch.response,g.transport);assert.equal(delivered,0);assert.throws(()=>pending.take());
});
test('identity revocation during callback and failed provider deny receipt while retaining primary error',()=>{
  const f=fixture('create',{request:(_raw,callback)=>{f.bucket.name='other';return callback(null,f.create.response,f.transport);}}),binding=f.bind();
  f.file.request_(f.raw,error=>assert.ok(error));assert.throws(()=>binding.take());try{binding.close();}catch{}
  const primary=Error('PRIVATE provider'),g=fixture('create',{request:()=>{throw primary;}}),failed=g.bind();
  assert.throws(()=>g.file.request_(g.raw,()=>{}),e=>e===primary);assert.throws(()=>failed.take());failed.close();
});
test('accessor drift poisons the scope without invoking getters and restoration never enables a retry',()=>{
  const f=fixture(),binding=f.bind(),name=f.file.name;let touches=0;
  Object.defineProperty(f.file,'name',{configurable:true,get(){touches++;return name;}});
  assert.throws(()=>f.file.request_(f.raw,()=>{}));assert.equal(touches,0);assert.equal(f.calls(),0);assert.equal(binding.diagnostic().unsafe,true);
  Object.defineProperty(f.file,'name',{configurable:true,writable:true,value:name});
  assert.throws(()=>f.file.request_(f.raw,()=>{}));assert.equal(f.calls(),0);binding.close();
});
test('additional source-frame scope callback cannot close then dispatch through a stale admission',()=>{
  const f=fixture();let binding;
  f.options.validateScope=()=>{if(binding)binding.close();return true;};binding=f.bind();
  assert.throws(()=>f.file.request_(f.raw,()=>{}));assert.equal(f.calls(),0);assert.equal(binding.diagnostic().unsafe,true);
});
