import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,PassThrough} from 'node:stream';
import {bindUploadFlowOwnedReadback} from '../tools/package6-upload-flow-runtime-owned-readback.mjs';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
import {createRequire} from 'node:module';
const {initialScanMetadata}=createRequire(import.meta.url)('../functions-public-intake/initial-scan-policy.js');
class Stamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(date){const n=date.getTime(),s=Math.floor(n/1000);return new Stamp(s,(n-s*1000)*1000000);}}
function deferred(){let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};}
function fixture(index=0){
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'c'.repeat(32),nowMillis:1000,Timestamp:Stamp}),object=plan.objects[index],storage={},bucket={name:object.bucket,parent:storage};
  const row={bucket:object.bucket,name:object.path,generation:'123',metageneration:'2',size:'9',contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{synthetic:'fixed'}};
  let gets=0,reads=0,meta=async()=>[structuredClone(row)],make=()=>Readable.from([Buffer.from(plan.expectedBytes.utf8)]);
  class File{getMetadata(){gets++;return meta();}createReadStream(options){reads++;assert.deepEqual(options,{start:0,end:8});return make();}}
  const file=new File();Object.assign(file,{bucket,storage,name:object.path,baseUrl:'/o',id:encodeURIComponent(object.path),generation:123});
  const options={plan,index,file,FileType:File,bucket,storage,generation:'123',metageneration:'2',expectedGetMetadata:File.prototype.getMetadata,expectedCreateReadStream:File.prototype.createReadStream};
  return {plan,row,file,bucket,options,bind:()=>bindUploadFlowOwnedReadback(options),counts:()=>({gets,reads}),metadata:fn=>meta=fn,stream:fn=>make=fn};
}
test('both exact owned generation-bound objects read capped bytes and stable metadata without ownership credit',async()=>{
  for(const index of [0,1]){const f=fixture(index),binding=f.bind(),reply=await binding.read();assert.equal(reply.bytes.toString(),f.plan.expectedBytes.utf8);assert.equal(reply.snapshot.path,f.plan.objects[index].path);assert.equal(reply.ownershipCredit,false);assert.equal(reply.cleanupReady,false);assert.equal(reply.executionReady,false);assert.deepEqual(f.counts(),{gets:2,reads:1});await assert.rejects(binding.read());binding.close();}
});
test('wrong instance, method, bucket, generation or lossy native generation refuses before any read',()=>{
  for(const mutate of [f=>f.file.name+='other',f=>f.bucket.name+='other',f=>f.options.generation='9007199254740993',f=>f.options.metageneration='0',f=>f.options.expectedGetMetadata=()=>{},f=>f.file.getMetadata=()=>{},f=>Object.setPrototypeOf(f.file,{})]){const f=fixture();mutate(f);assert.throws(f.bind,/P6_UPLOAD_OWNED_READBACK_DENIED/);assert.deepEqual(f.counts(),{gets:0,reads:0});}
});
test('metadata identity, generation, metageneration, body caps and content mismatches never confirm',async()=>{
  for(const fault of ['name','generation','metageneration','size','cacheControl','getter','short','long','wrong','text','metadata-change']){
    const f=fixture();let reads=0;
    f.metadata(async()=>{const row=structuredClone(f.row);if(['name','generation','metageneration','size','cacheControl'].includes(fault))row[fault]+='0';
      if(fault==='getter')Object.defineProperty(row,'generation',{get(){assert.fail('getter evaluated');}});
      if(fault==='metadata-change'&&++reads===2)row.metadata.synthetic='changed';return [row];});
    if(['short','long','wrong','text'].includes(fault))f.stream(()=>Readable.from([fault==='text'?'%PDF-test':Buffer.from(fault==='short'?'%PDF-tes':fault==='long'?'%PDF-test!':'%PDF-xxxx')]));
    const binding=f.bind();await assert.rejects(binding.read(),/P6_UPLOAD_OWNED_READBACK_DENIED/);assert.equal(binding.diagnostic().unsafe,true);assert.equal(binding.diagnostic().cleanupReady,false);binding.close();
  }
});
test('close or identity drift during metadata awaits cannot dispatch a later stream or return stale success',async()=>{
  for(const phase of ['first-close','first-drift','last-close']){
    const f=fixture(),held=deferred();let calls=0;f.metadata(()=>{calls++;return calls===(phase==='last-close'?2:1)?held.promise:Promise.resolve([structuredClone(f.row)]);});
    const binding=f.bind(),pending=binding.read();await Promise.resolve();await Promise.resolve();
    if(phase==='last-close'){while(f.counts().gets<2)await new Promise(resolve=>setImmediate(resolve));}
    if(phase==='first-drift')f.file.generation=124;else binding.close();
    assert.equal(binding.diagnostic().pending,true);held.resolve([structuredClone(f.row)]);await assert.rejects(pending,/P6_UPLOAD_OWNED_READBACK_DENIED/);
    if(phase!=='last-close')assert.equal(f.counts().reads,0);assert.equal(binding.diagnostic().pending,false);
  }
});
test('close during stream, early close and provider failure keep sanitized primary and separate destroy failure',async()=>{
  for(const fault of ['cancel','early','error','destroy']){
    const f=fixture(),stream=new PassThrough();f.stream(()=>stream);if(fault==='destroy')stream.destroy=()=>{throw Error('private close failure');};
    const binding=f.bind(),pending=binding.read();await Promise.resolve();await Promise.resolve();
    if(fault==='cancel')binding.close();else if(fault==='early')stream.destroy();else stream.emit('error',Error('private provider failure'));
    await assert.rejects(pending,error=>error.message==='P6_UPLOAD_OWNED_READBACK_DENIED');assert.equal(binding.diagnostic().closureFailure,fault==='destroy');binding.close();
  }
});
test('factory and listener-registration reentry close late resources; late errors cannot escape or confirm',async()=>{
  for(const phase of ['factory','listener']){
    const f=fixture(),stream=new PassThrough(),binding=f.bind();
    if(phase==='listener')stream.on('newListener',name=>{if(name==='data')binding.close();});
    f.stream(()=>{if(phase==='factory')binding.close();return stream;});
    await assert.rejects(binding.read(),/P6_UPLOAD_OWNED_READBACK_DENIED/);assert.equal(stream.destroyed,true);
    assert.equal(stream.listenerCount('data'),0);assert.equal(stream.listenerCount('end'),0);
    assert.doesNotThrow(()=>stream.emit('error',Error('private late provider')));assert.equal(binding.diagnostic().cleanupReady,false);
  }
});
test('owned snapshots compose with the actual copy-content checker without converting shape into ownership',async()=>{
  const source=fixture(0),destination=fixture(1),plan=source.plan;
  source.row.metadata={palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine',palSha256:plan.expectedBytes.sha256};
  destination.row.metadata=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
    originalIdentity:{path:plan.objects[0].path,generation:'123',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256}});
  const left=await source.bind().read(),right=await destination.bind().read();
  const receipt={version:1,request:1,sourceGeneration:'123',sourceMetageneration:'2',destination:{bucket:plan.objects[1].bucket,name:plan.objects[1].path,generation:'123',metageneration:'2',size:'9',contentType:'application/pdf'},ownershipCredit:false,cleanupReady:false};
  const result=checkUploadFlowCopyReadback(plan,{receipt,source:left.snapshot,destination:right.snapshot,sourceBytes:left.bytes,destinationBytes:right.bytes});
  assert.equal(result.contentAndVersionsMatch,true);assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);
});
test('post-end stream error during held final metadata denies and destroys the still-owned resource',async()=>{
  const f=fixture(),stream=new PassThrough({autoDestroy:false}),held=deferred();let calls=0;
  f.metadata(()=>++calls===2?held.promise:Promise.resolve([structuredClone(f.row)]));f.stream(()=>stream);
  const binding=f.bind(),pending=binding.read();stream.end(Buffer.from(f.plan.expectedBytes.utf8));
  while(f.counts().gets<2)await new Promise(resolve=>setImmediate(resolve));
  assert.doesNotThrow(()=>stream.emit('error',Error('private late-after-end error')));held.resolve([structuredClone(f.row)]);
  await assert.rejects(pending,/P6_UPLOAD_OWNED_READBACK_DENIED/);assert.equal(stream.destroyed,true);assert.equal(binding.diagnostic().unsafe,true);
});
test('throwing listener removal still settles sanitized denial and attempts remaining resource cleanup',async()=>{
  const f=fixture(),stream=new PassThrough({autoDestroy:false});let thrown=false;
  stream.on('removeListener',name=>{if(name==='data'&&!thrown){thrown=true;throw Error('private listener cleanup');}});f.stream(()=>stream);
  const binding=f.bind(),pending=binding.read().then(()=> 'unexpected-success',error=>error.message);
  assert.doesNotThrow(()=>stream.end(Buffer.from(f.plan.expectedBytes.utf8)));
  const result=await Promise.race([pending,new Promise(resolve=>setTimeout(()=>resolve('unsettled'),100))]);
  assert.equal(result,'P6_UPLOAD_OWNED_READBACK_DENIED');assert.equal(binding.diagnostic().pending,false);
  assert.equal(binding.diagnostic().closureFailure,true);assert.equal(stream.destroyed,true);assert.equal(stream.listenerCount('end'),0);
});
test('final disposal cannot return success after synchronous error or close reentry poisons the binding',async()=>{
  for(const fault of ['error','close']){
    const f=fixture(),stream=new PassThrough({autoDestroy:false}),binding=f.bind(),original=stream.destroy;
    stream.destroy=function(){if(fault==='error')this.emit('error',Error('private final disposal'));else binding.close();return original.call(this);};
    f.stream(()=>stream);const pending=binding.read();stream.end(Buffer.from(f.plan.expectedBytes.utf8));
    await assert.rejects(pending,/P6_UPLOAD_OWNED_READBACK_DENIED/);assert.equal(stream.destroyed,true);
  }
});
