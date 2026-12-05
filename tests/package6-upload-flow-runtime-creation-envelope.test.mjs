import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {uploadMutationFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {buildUploadFlowJournalSource} from '../tools/package6-upload-flow-runtime-journal-source.mjs';
import {createUploadFlowQualificationJournal} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {projectUploadFlowCreateEnvelope,projectUploadFlowMetadataEnvelope,inspectUploadFlowCreateEnvelopeSource,createUploadFlowCreateEnvelopeBoundary,createUploadFlowCreateEnvelopeWitness,createUploadFlowMetadataEnvelopeWitness} from '../tools/package6-upload-flow-runtime-creation-envelope.mjs';
import {createUploadFlowRewriteClosureCandidate} from '../tools/package6-upload-flow-runtime-rewrite-closure-model.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
import {uploadRewriteFixture} from './helpers/package6-upload-mutation-fixture.mjs';
function fixture(){
  const f=uploadMutationFixture(),stream=Object.create(null),r=f.create.request;
  const raw={method:r.method,uri:r.uri,qs:{...r.qs},timeout:0,maxRetries:0,multipart:[
    {'Content-Type':'application/json',body:JSON.stringify(r.metadata)},
    {'Content-Type':f.plan.expectedBytes.contentType,body:stream}],[Symbol.for('GCCL_GCS_CMD')]:undefined};
  return {...f,stream,raw};
}
test('exact retained source and raw multipart envelope compose with existing mutation preflight without ownership credit',()=>{
  const f=fixture(),contract=inspectUploadFlowCreateEnvelopeSource();
  assert.equal(contract.nativeInstalled,false);assert.equal(contract.executionReady,false);
  assert.deepEqual(projectUploadFlowCreateEnvelope(f.plan,f.raw,f.stream),f.create.request);
  let calls=0,delivered=0;const handle={},response={},transport={};
  const boundary=createUploadFlowCreateEnvelopeBoundary({plan:f.plan,stream:f.stream,journal:line=>{
    const event=JSON.parse(line);assert.equal(event.kind,'PLANNED_SOURCE_CREATE');assert.equal(event.request,1);
    assert.equal(line.includes(f.plan.request.token),false);return true;},
    request:(raw,cb)=>{calls++;assert.equal(raw,f.raw);cb(null,response,transport);return handle;}});
  assert.equal(calls,0);assert.equal(boundary.invoke(f.raw,(e,b,r)=>{assert.equal(e,null);assert.equal(b,response);assert.equal(r,transport);delivered++;}),handle);
  assert.equal(calls,1);assert.equal(delivered,1);assert.equal(boundary.diagnostic().responseValidated,false);
  assert.equal(boundary.diagnostic().cleanupReady,false);assert.throws(()=>boundary.invoke(f.raw,()=>{}));
});
test('wrong streams destinations preconditions retries headers and duplicate JSON cannot be admitted',()=>{
  for(const change of [f=>f.raw.multipart[1].body={},f=>f.raw.uri+='other',f=>f.raw.qs.ifGenerationMatch=1,
    f=>f.raw.timeout=1,f=>f.raw.maxRetries=1,f=>f.raw.headers={Authorization:'PRIVATE'},
    f=>f.raw[Symbol.for('GCCL_GCS_CMD')]='other',f=>f.raw.multipart.push({}),
    f=>f.raw.multipart[0].body='{"contentType":"bad",'+f.raw.multipart[0].body.slice(1),
    f=>f.raw.multipart[0].body=' '.repeat(4097),f=>f.raw.multipart[1]['Content-Type']='text/plain']){
    const f=fixture();change(f);assert.throws(()=>projectUploadFlowCreateEnvelope(f.plan,f.raw,f.stream));
  }
});
test('accessor envelope or multipart entries deny without executing getters or reading the body stream',()=>{
  for(const site of ['raw','part','array']){
    const f=fixture();let touches=0;
    if(site==='raw')Object.defineProperty(f.raw,'method',{enumerable:true,get(){touches++;return 'POST';}});
    if(site==='part')Object.defineProperty(f.raw.multipart[0],'body',{enumerable:true,get(){touches++;return '{}';}});
    if(site==='array')Object.defineProperty(f.raw.multipart,'0',{enumerable:true,get(){touches++;return {};}});
    assert.throws(()=>projectUploadFlowCreateEnvelope(f.plan,f.raw,f.stream));assert.equal(touches,0);
  }
});
test('journal close reentry uncertainty and mutation all stop before injected dispatch',()=>{
  for(const mode of ['close','reentry','promise','false','throw','mutation']){
    const f=fixture();let calls=0,boundary;
    boundary=createUploadFlowCreateEnvelopeBoundary({plan:f.plan,stream:f.stream,journal:()=>{
      if(mode==='close')boundary.close();if(mode==='reentry')assert.throws(()=>boundary.invoke(f.raw,()=>{}));
      if(mode==='promise')return Promise.resolve(true);if(mode==='false')return false;if(mode==='throw')throw Error('PRIVATE');
      if(mode==='mutation')f.raw.qs.ifGenerationMatch=1;return true;},request:()=>calls++});
    assert.throws(()=>boundary.invoke(f.raw,()=>{}));assert.equal(calls,0);assert.equal(boundary.diagnostic().unsafe,true);
  }
});
test('synchronous provider and consumer errors retain identity while duplicate and closed callbacks cannot deliver',()=>{
  for(const stage of ['provider','consumer']){
    const f=fixture(),primary=Error('PRIVATE'),boundary=createUploadFlowCreateEnvelopeBoundary({plan:f.plan,stream:f.stream,journal:()=>true,
      request:(_r,cb)=>{if(stage==='provider')throw primary;return cb(null,{});}});
    assert.throws(()=>boundary.invoke(f.raw,()=>{throw primary;}),e=>e===primary);assert.equal(boundary.diagnostic().unsafe,true);
  }
  const f=fixture();let cb,calls=0;const boundary=createUploadFlowCreateEnvelopeBoundary({plan:f.plan,stream:f.stream,journal:()=>true,request:(_r,next)=>{cb=next;}});
  boundary.invoke(f.raw,()=>calls++);assert.throws(()=>boundary.close());cb(null,{});assert.equal(calls,0);
  const g=fixture();let saved,delivered=0;const other=createUploadFlowCreateEnvelopeBoundary({plan:g.plan,stream:g.stream,journal:()=>true,request:(_r,next)=>{saved=next;next(null,{});}});
  other.invoke(g.raw,()=>delivered++);saved(null,{});assert.equal(delivered,1);assert.equal(other.diagnostic().unsafe,true);
});
test('existing capped journal accepts the one raw-envelope intent slot without a new event or extra admission',()=>{
  const f=fixture(),built=buildUploadFlowJournalSource(),lines=[];
  const make=vm.runInNewContext(built.source.replace('export function createUploadFlowJournalWriter','function createUploadFlowJournalWriter')+'\ncreateUploadFlowJournalWriter;',
    {Buffer,Object,JSON,Number,Error});
  const writer=make({file:built.manifest.file,io:{openSync:()=>7,writeSync:(_fd,b)=>{lines.push(b.toString());return b.length;},fsyncSync:()=>{},closeSync:()=>{}}});
  createUploadFlowQualificationJournal(f.plan,{create:writer.create,append:writer.append});
  let calls=0;const boundary=createUploadFlowCreateEnvelopeBoundary({plan:f.plan,stream:f.stream,journal:writer.append,request:(_raw,cb)=>{calls++;cb(null,f.create.response);}});
  boundary.invoke(f.raw,(e,b)=>{assert.equal(e,null);assert.equal(b,f.create.response);});
  assert.equal(calls,1);assert.equal(lines.length,2);assert.equal(JSON.parse(lines[1]).kind,'PLANNED_SOURCE_CREATE');
  assert.equal(boundary.diagnostic().responseValidated,false);assert.equal(writer.diagnostic().unsafe,false);writer.close();
});
test('metadata pre-request_ envelope binds owned file path and current generation to existing policy',()=>{
  const f=fixture(),scope={bucket:f.plan.objects[0].bucket,path:f.plan.objects[0].path,baseUrl:'/o',id:encodeURIComponent(f.plan.objects[0].path)};
  const raw={...f.patch.request,uri:''};
  assert.deepEqual(projectUploadFlowMetadataEnvelope(f.plan,raw,f.patch.before,scope),f.patch.request);
  assert.equal(raw.uri,''); // Do not rewrite SDK request or synthesize a response.
  for(const alter of [r=>r.uri='o/other',r=>r.method='DELETE',r=>r.qs={generation:124},r=>r.headers={Authorization:'PRIVATE'},
    r=>r.json={...r.json,cacheControl:'public'}]){
    const changed=structuredClone(raw);alter(changed);assert.throws(()=>projectUploadFlowMetadataEnvelope(f.plan,changed,f.patch.before,scope));
  }
  for(const key of ['bucket','path','baseUrl','id'])assert.throws(()=>projectUploadFlowMetadataEnvelope(f.plan,raw,f.patch.before,{...scope,[key]:'other'}));
});
test('unregistered plan and accessor file scope refuse before reading untrusted plan or scope fields',()=>{
  const f=fixture();let touched=0;
  const plan={get expectedBytes(){touched++;return f.plan.expectedBytes;}};
  assert.throws(()=>projectUploadFlowCreateEnvelope(plan,f.raw,f.stream));assert.equal(touched,0);
  const scope={bucket:f.plan.objects[0].bucket,path:f.plan.objects[0].path,baseUrl:'/o',id:encodeURIComponent(f.plan.objects[0].path)};
  Object.defineProperty(scope,'id',{enumerable:true,get(){touched++;return 'other';}});
  assert.throws(()=>projectUploadFlowMetadataEnvelope(f.plan,{...f.patch.request,uri:''},f.patch.before,scope));assert.equal(touched,0);
});
test('raw creation composes with actual mutation witness and capped journal preserving callback and handle identity',()=>{
  const f=fixture(),built=buildUploadFlowJournalSource(),lines=[];
  const make=vm.runInNewContext(built.source.replace('export function createUploadFlowJournalWriter','function createUploadFlowJournalWriter')+'\ncreateUploadFlowJournalWriter;',{Buffer,Object,JSON,Number,Error});
  const writer=make({file:built.manifest.file,io:{openSync:()=>7,writeSync:(_fd,b)=>{lines.push(b.toString());return b.length;},fsyncSync:()=>{},closeSync:()=>{}}});
  createUploadFlowQualificationJournal(f.plan,{create:writer.create,append:writer.append});
  const body={...f.create.response,id:'provider resource extras are not journaled'},response={},handle={};let calls=0;
  const witness=createUploadFlowCreateEnvelopeWitness({plan:f.plan,stream:f.stream,journal:writer.append,request:(raw,cb)=>{
    calls++;assert.equal(raw,f.raw);assert.equal(lines.length,2);cb(null,body,response);return handle;}});
  assert.equal(witness.invoke(f.raw,(e,b,r)=>{assert.equal(e,null);assert.equal(b,body);assert.equal(r,response);assert.equal(lines.length,3);}),handle);
  const observed=witness.take();assert.equal(observed.sourceGeneration,'123');assert.equal(observed.ownershipCredit,false);assert.equal(calls,1);
  assert.deepEqual(lines.slice(1).map(s=>JSON.parse(s).kind),['PLANNED_SOURCE_CREATE','OBSERVED_SOURCE_CREATE']);
  assert.equal(lines.join('').includes(body.id),false);writer.close();
});
test('raw creation missing fields wrong versions and metadata mutation during journal never credit a receipt',()=>{
  for(const mode of ['missing','wrong','mutation']){
    const f=fixture();let delivered=0;
    if(mode==='missing')delete f.create.response.generation;if(mode==='wrong')f.create.response.generation='0123';
    const witness=createUploadFlowCreateEnvelopeWitness({plan:f.plan,stream:f.stream,journal:line=>{
      if(mode==='mutation'&&JSON.parse(line).kind==='OBSERVED_SOURCE_CREATE')f.create.response.generation='124';return true;},request:(_raw,cb)=>cb(null,f.create.response,{})});
    if(mode==='mutation')assert.throws(()=>witness.invoke(f.raw,()=>delivered++));
    else witness.invoke(f.raw,error=>{assert.ok(error);delivered++;});
    assert.throws(()=>witness.take());assert.equal(witness.diagnostic().unsafe,true);assert.equal(delivered,mode==='mutation'?0:1);
  }
});
test('raw creation prewrite cancel blocks all dispatch and failed provider preserves exact primary error',()=>{
  const f=fixture();let calls=0,witness;
  witness=createUploadFlowCreateEnvelopeWitness({plan:f.plan,stream:f.stream,journal:()=>{witness.close();return true;},request:()=>calls++});
  assert.throws(()=>witness.invoke(f.raw,()=>{}));assert.equal(calls,0);
  const g=fixture(),primary=Error('PRIVATE');const failed=createUploadFlowCreateEnvelopeWitness({plan:g.plan,stream:g.stream,journal:()=>true,request:(_raw,cb)=>cb(primary,undefined,{})});
  failed.invoke(g.raw,error=>assert.equal(error,primary));assert.throws(()=>failed.take());
});
test('raw composed synchronous provider throw retains primary identity while receipt remains poisoned',()=>{
  const f=fixture(),primary=Error('PRIVATE synchronous provider');
  const witness=createUploadFlowCreateEnvelopeWitness({plan:f.plan,stream:f.stream,journal:()=>true,request:()=>{throw primary;}});
  assert.throws(()=>witness.invoke(f.raw,()=>assert.fail('no callback expected')),e=>e===primary);
  assert.equal(witness.diagnostic().unsafe,true);assert.throws(()=>witness.take());
});
function metadataScope(f){return {bucket:f.plan.objects[0].bucket,path:f.plan.objects[0].path,baseUrl:'/o',id:encodeURIComponent(f.plan.objects[0].path)};}
test('raw metadata callback composition preserves body transport and handle without claiming conditional metadata authority',()=>{
  const f=fixture(),raw={...f.patch.request,uri:''},transport={},handle={},events=[];
  const witness=createUploadFlowMetadataEnvelopeWitness({plan:f.plan,before:f.patch.before,fileScope:metadataScope(f),journal:line=>{events.push(JSON.parse(line));return true;},
    request:(request,cb)=>{assert.equal(request,raw);cb(null,f.patch.response,transport);return handle;}});
  assert.equal(witness.invoke(raw,(e,body,response)=>{assert.equal(e,null);assert.equal(body,f.patch.response);assert.equal(response,transport);}),handle);
  const observed=witness.take();assert.equal(observed.metageneration,'2');assert.equal(observed.conditionalMetadataObserved,false);assert.equal(observed.cleanupReady,false);
  assert.deepEqual(events.map(e=>e.kind),['PLANNED_SOURCE_METADATA','OBSERVED_SOURCE_METADATA']);
});
test('raw metadata scope change at prewrite or reply mutation after journal prevents dispatch or usable delivery',()=>{
  for(const mode of ['scope','reply']){
    const f=fixture(),scope=metadataScope(f),raw={...f.patch.request,uri:''};let calls=0,delivered=0;
    const witness=createUploadFlowMetadataEnvelopeWitness({plan:f.plan,before:f.patch.before,fileScope:scope,journal:line=>{
      const e=JSON.parse(line);if(mode==='scope')scope.id+='other';if(mode==='reply'&&e.kind==='OBSERVED_SOURCE_METADATA')f.patch.response.generation='124';return true;},
      request:(_raw,cb)=>{calls++;cb(null,f.patch.response,{});}});
    assert.throws(()=>witness.invoke(raw,()=>delivered++));assert.equal(calls,mode==='scope'?0:1);assert.equal(delivered,0);assert.throws(()=>witness.take());
  }
});
test('raw creation metadata corrected rewrite and content readback fit actual eight-line journal without release or cleanup credit',()=>{
  const f=fixture(),rewrite=uploadRewriteFixture(),built=buildUploadFlowJournalSource(),lines=[];
  const make=vm.runInNewContext(built.source.replace('export function createUploadFlowJournalWriter','function createUploadFlowJournalWriter')+'\ncreateUploadFlowJournalWriter;',{Buffer,Object,JSON,Number,Error});
  const writer=make({file:built.manifest.file,io:{openSync:()=>7,writeSync:(_fd,b)=>{lines.push(b.toString());return b.length;},fsyncSync:()=>{},closeSync:()=>{}}});
  const journal=createUploadFlowQualificationJournal(f.plan,{create:writer.create,append:writer.append});
  journal.reserveAuditWrite('sensitiveVaultAuditEvents/12345678-1234-1234-1234-123456789abc');
  const creation=createUploadFlowCreateEnvelopeWitness({plan:f.plan,stream:f.stream,journal:writer.append,request:(_raw,cb)=>cb(null,f.create.response,{})});
  creation.invoke(f.raw,e=>assert.equal(e,null));assert.equal(creation.take().sourceGeneration,'123');
  const metadata=createUploadFlowMetadataEnvelopeWitness({plan:f.plan,before:f.patch.before,fileScope:metadataScope(f),journal:writer.append,request:(_raw,cb)=>cb(null,f.patch.response,{})});
  metadata.invoke({...f.patch.request,uri:''},e=>assert.equal(e,null));assert.equal(metadata.take().metageneration,'2');
  const copy=createUploadFlowRewriteClosureCandidate({plan:f.plan,source:rewrite.source,journal:writer.append,request:(_raw,cb)=>cb(null,rewrite.response)});
  copy.begin();copy.invoke(rewrite.options,e=>assert.equal(e,null));const receipt=copy.take();
  const source={...f.plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,metadata:f.patch.response.metadata};
  const destination={...f.plan.objects[1],generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,metadata:rewrite.options.json.metadata};
  const result=checkUploadFlowCopyReadback(f.plan,{receipt,source,destination,sourceBytes:Buffer.from(f.plan.expectedBytes.utf8),destinationBytes:Buffer.from(f.plan.expectedBytes.utf8)});
  assert.equal(result.contentAndVersionsMatch,true);assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);
  assert.equal(source.metadata.palSecurityStatus,'quarantine');assert.equal(lines.length,8);assert.equal(writer.diagnostic().unsafe,false);writer.close();
});
