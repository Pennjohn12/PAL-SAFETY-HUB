import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {uploadMutationFixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {createUploadFlowMutationWitness} from '../tools/package6-upload-flow-runtime-mutation-witness.mjs';
import {buildUploadFlowJournalSource} from '../tools/package6-upload-flow-runtime-journal-source.mjs';
import {createUploadFlowQualificationJournal} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {createUploadFlowRewriteWitness} from '../tools/package6-upload-flow-runtime-rewrite-witness.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
function fixture(kind='create',hooks={}){
  const f=uploadMutationFixture(),row=kind==='create'?f.create:f.patch,events=[];let calls=0,complete;
  const witness=createUploadFlowMutationWitness({plan:f.plan,kind,before:row.before,
    journal:line=>{events.push(JSON.parse(line));return hooks.journal?.(line)??true;},
    request:(options,callback)=>{calls++;complete=callback;return hooks.request?hooks.request(options,callback):callback(null,row.response);}});
  return {f,row,events,witness,calls:()=>calls,complete:(...args)=>complete(...args)};
}
test('both fixed mutation kinds journal intent before dispatch and response before same-response consumer',()=>{
  for(const kind of ['create','metadata']){
    const f=fixture(kind,{request:(options,callback)=>{
      assert.equal(Object.isFrozen(options),true);assert.equal(f.events.length,1);callback(null,f.row.response);return 'owned-handle';}});
    assert.equal(f.calls(),0);let delivered=0;
    assert.equal(f.witness.invoke(f.row.request,(error,response)=>{assert.equal(error,null);assert.equal(response,f.row.response);assert.equal(f.events.length,2);delivered++;}),'owned-handle');
    const receipt=f.witness.take();assert.equal(delivered,1);assert.equal(f.calls(),1);assert.equal(receipt.request,1);assert.equal(receipt.ownershipCredit,false);
    assert.throws(()=>f.witness.invoke(f.row.request,()=>{}));
  }
});
test('invalid request or uncertain prewrite journal prevents dispatch with sticky refusal',()=>{
  for(const mode of ['request','journal-false','journal-promise','journal-throws']){
    const f=fixture('create',{journal:()=>{if(mode==='journal-throws')throw Error('PRIVATE');return mode==='journal-promise'?Promise.resolve(true):mode!=='journal-false';}});
    if(mode==='request')f.row.request.qs.ifGenerationMatch=1;
    assert.throws(()=>f.witness.invoke(f.row.request,()=>{}));assert.equal(f.calls(),0);assert.equal(f.witness.diagnostic().unsafe,true);
    assert.throws(()=>f.witness.invoke(f.row.request,()=>{}));assert.equal(f.calls(),0);
  }
});
test('journal reentry close or invoke cannot dispatch a stale or second mutation',()=>{
  for(const mode of ['close','invoke']){
    const f=fixture('create',{journal:()=>{if(mode==='close')f.witness.close();else assert.throws(()=>f.witness.invoke(f.row.request,()=>{}));return true;}});
    assert.throws(()=>f.witness.invoke(f.row.request,()=>{}));assert.equal(f.calls(),0);assert.equal(f.witness.diagnostic().unsafe,true);
  }
});
test('request and before snapshots resist caller mutation while response mutation during journaling refuses',()=>{
  const f=fixture('metadata',{journal:()=>{f.row.request.method='DELETE';f.row.before.generation='999';return true;},request:(options,callback)=>{
    assert.equal(options.method,'PATCH');assert.equal(options.qs.generation,123);callback(null,f.row.response);}});
  f.witness.invoke(f.row.request,error=>assert.equal(error,null));assert.equal(f.witness.take().sourceGeneration,'123');
  const g=fixture('create',{journal:()=>{if(g.events.length===2)g.row.response.generation='124';return true;}});
  g.witness.invoke(g.row.request,error=>assert.equal(error.code,'P6_UPLOAD_MUTATION_WITNESS_DENIED'));assert.throws(()=>g.witness.take());
});
test('provider consumer and closure failures remain separate; late callbacks cannot credit a receipt',()=>{
  const primary=Error('PRIVATE provider'),f=fixture('create',{request:(_options,callback)=>callback(primary)});
  f.witness.invoke(f.row.request,error=>assert.equal(error,primary));assert.throws(()=>f.witness.take());
  const g=fixture('create',{request:()=>{}});g.witness.invoke(g.row.request,()=>{});assert.throws(()=>g.witness.close());
  g.complete(null,g.row.response);assert.throws(()=>g.witness.take());
  const consumer=Error('PRIVATE consumer'),h=fixture();assert.throws(()=>h.witness.invoke(h.row.request,()=>{throw consumer;}),e=>e===consumer);
  assert.throws(()=>h.witness.take());
  const k=fixture();k.witness.invoke(k.row.request,()=>{});k.witness.take();k.complete(null,k.row.response);assert.equal(k.witness.diagnostic().unsafe,true);
});
test('full eight-line planning mutation and rewrite journal fits existing cap with synthetic IO only',()=>{
  const f=uploadMutationFixture(),built=buildUploadFlowJournalSource(),lines=[];
  const make=vm.runInNewContext(built.source.replace('export function createUploadFlowJournalWriter','function createUploadFlowJournalWriter')+'\ncreateUploadFlowJournalWriter;',{Buffer,Object,JSON,Number,Error});
  const writer=make({file:built.manifest.file,io:{openSync:()=>9,writeSync:(_fd,bytes)=>{lines.push(bytes.toString());return bytes.length;},fsyncSync:()=>{},closeSync:()=>{}}});
  const planned=createUploadFlowQualificationJournal(f.plan,{create:writer.create,append:writer.append});
  planned.reserveAuditWrite('sensitiveVaultAuditEvents/12345678-1234-1234-1234-123456789abc');
  for(const row of [f.create,f.patch]){
    const witness=createUploadFlowMutationWitness({plan:f.plan,kind:row.kind,before:row.before,journal:writer.append,
      request:(_request,callback)=>callback(null,row.response)});
    witness.invoke(row.request,error=>assert.equal(error,null));assert.equal(witness.take().cleanupReady,false);
  }
  const source={...f.plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',sha256:f.plan.expectedBytes.sha256},target=f.plan.objects[1];
  const metadata=initialScanMetadata({authorizationId:f.plan.request.authorizationId,intakeId:f.plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
    originalIdentity:{path:source.path,generation:source.generation,size:source.size,contentType:source.contentType,sha256:source.sha256}});
  const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:target.bucket,name:target.path,
    generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'}};
  const rewrite=createUploadFlowRewriteWitness({plan:f.plan,source,journal:writer.append,request:(_request,callback)=>callback(null,response)});
  rewrite.begin();rewrite.invoke({method:'POST',uri:`/o/${encodeURIComponent(source.path)}/rewriteTo/b/${target.bucket}/o/${encodeURIComponent(target.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,metadata},headers:{}},error=>assert.equal(error,null));
  assert.equal(rewrite.take().ownershipCredit,false);
  assert.equal(lines.length,8);for(const secret of [f.plan.request.token,f.plan.request.grantToken,f.plan.request.notes])assert.equal(lines.join('').includes(secret),false);
  assert.throws(()=>writer.append(JSON.stringify({version:1,kind:'PLANNED_SOURCE_CREATE'})+'\n'));writer.close();
  assert.equal(writer.diagnostic().cleanupReady,false);assert.equal(writer.diagnostic().unsafe,true);
});
