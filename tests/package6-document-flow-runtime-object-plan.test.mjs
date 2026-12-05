import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {prepareDocumentFlowJourneyPlan,prepareDocumentFlowRuntimePlan,documentFlowGrantPaths} from '../tools/package6-document-flow-runtime-plan.mjs';
import {prepareDocumentFlowObjectPlan,validateUploadFlowObjectPlan,uploadFlowObjectPlanName,bindScopedUploadFlowObjectObservation,isCurrentDocumentObjectPlan} from '../tools/package6-document-flow-runtime-object-plan.mjs';
import {validateUploadFlowWritePaths} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {checkUploadFlowObjectMutationRequest} from '../tools/package6-upload-flow-runtime-mutation-contract.mjs';
import {checkUploadFlowRewriteRequest} from '../tools/package6-upload-flow-runtime-copy-contract.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
import {bindUploadFlowOwnedFileRequests} from '../tools/package6-upload-flow-runtime-owned-file-binding.mjs';
import {bindUploadFlowOwnedReadback} from '../tools/package6-upload-flow-runtime-owned-readback.mjs';
import {createUploadFlowRewriteClosureCandidate} from '../tools/package6-upload-flow-runtime-rewrite-closure-model.mjs';
import {prepareUploadOwnedDeleteRequests} from '../tools/package6-upload-flow-runtime-delete-contract.mjs';
import {projectUploadFlowCreateEnvelope} from '../tools/package6-upload-flow-runtime-creation-envelope.mjs';
import {createUploadFlowMutationWitness} from '../tools/package6-upload-flow-runtime-mutation-witness.mjs';
import {uploadMutationFixture,uploadRewriteFixture} from './helpers/package6-upload-mutation-fixture.mjs';
const {initialScanMetadata,initialScanPath}=createRequire(import.meta.url)('../functions-public-intake/initial-scan-policy.js');
const sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
function fixture(authorizationId='actual-dynamic-grant-01'){
  const journey=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'d'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const plan=prepareDocumentFlowObjectPlan({journeyPlan:journey,authorizationId});
  const source={...plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',
    metadata:{palUploadAuthorization:authorizationId,palSecurityStatus:'quarantine',palSha256:plan.expectedBytes.sha256}};
  const destination={...plan.objects[1],generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:source.cacheControl,
    metadata:{...initialScanMetadata({authorizationId,intakeId:journey.intakeId,folder:'payrollIdUploads',name:plan.name,
      originalIdentity:{path:source.path,generation:source.generation,size:9,contentType:source.contentType,sha256:plan.expectedBytes.sha256}})}};
  const identity={bucket:source.bucket,path:source.path,generation:source.generation,metageneration:source.metageneration,size:9,contentType:source.contentType,sha256:plan.expectedBytes.sha256};
  const request={method:'POST',uri:`/o/${encodeURIComponent(source.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:source.contentType,cacheControl:source.cacheControl,metadata:{...destination.metadata}},headers:{}};
  const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,name:destination.path,
    generation:'456',metageneration:'1',size:'9',contentType:destination.contentType}};
  return {plan,journey,source,destination,identity,request,response};
}
test('current branded journey derives exact two dynamic object paths/current filename, not old documents',()=>{
  const x=fixture();validateUploadFlowObjectPlan(x.plan);
  assert.equal(x.plan.objects[0].path,documentFlowGrantPaths(x.journey,x.plan.request.authorizationId).sourcePath);
  assert.equal(x.plan.objects[1].path,initialScanPath(x.plan.request.authorizationId,'synthetic-document.pdf'));
  assert.equal(uploadFlowObjectPlanName(x.plan),'synthetic-document.pdf');assert.equal(x.plan.expectedBytes.utf8,'%PDF-test');
  assert.equal(x.plan.objects.length,2);assert.equal(Object.hasOwn(x.plan,'fixedPaths'),false);assert.equal(Object.hasOwn(x.plan,'seeds'),false);
  assert.equal(Object.hasOwn(x.plan,'maxDocumentPaths'),false);assert.throws(()=>validateUploadFlowWritePaths(x.plan,[]));
  assert.equal(isCurrentDocumentObjectPlan(x.plan),true);assert.equal(isCurrentDocumentObjectPlan({...x.plan}),false);
  for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(x.plan[key],false);
});
test('copied/forged/proxy plans, foundation-only scope and malformed grant IDs are denied',()=>{
  const x=fixture();assert.throws(()=>validateUploadFlowObjectPlan({...x.plan}));
  assert.throws(()=>validateUploadFlowObjectPlan(new Proxy(x.plan,{})));
  const foundation=prepareDocumentFlowRuntimePlan({owner:x.journey.owner,sourceBucket:x.journey.sourceBucket,scanBucket:x.journey.scanBucket});
  assert.throws(()=>prepareDocumentFlowObjectPlan({journeyPlan:foundation,authorizationId:'actual-grant'}));
  for(const authorizationId of ['short','id/escape','../outside','actual-grant\n','a'.repeat(181)])assert.throws(()=>prepareDocumentFlowObjectPlan({journeyPlan:x.journey,authorizationId}));
  let getters=0;const input={journeyPlan:x.journey};Object.defineProperty(input,'authorizationId',{enumerable:true,get(){getters++;return 'actual-grant';}});
  assert.throws(()=>prepareDocumentFlowObjectPlan(input));assert.equal(getters,0);
  let traps=0;const observation=new Proxy({},{getPrototypeOf(){traps++;return Object.prototype;}});
  assert.throws(()=>checkUploadFlowObjectMutationRequest({...x.plan},observation));assert.equal(traps,0);
});
test('current scope cannot enter old simple/multipart creation or cleanup paths',()=>{
  const x=fixture();assert.throws(()=>checkUploadFlowObjectMutationRequest(x.plan,{kind:'create',before:null,request:{}}));
  assert.throws(()=>projectUploadFlowCreateEnvelope(x.plan,{},{}));
  assert.throws(()=>prepareUploadOwnedDeleteRequests(x.plan,[]));
});
test('exact source and scan observations bind current paths/bytes while versions stay exact',()=>{
  for(const index of [0,1]){
    const x=fixture(),row={...x.plan.objects[index],generation:'123',size:9,contentType:'application/pdf',sha256:x.plan.expectedBytes.sha256};
    assert.equal(bindScopedUploadFlowObjectObservation(x.plan,row).ownershipCredit,false);
    for(const change of [{path:row.path+'-other'},{bucket:'wrong-bucket'},{generation:'9007199254740993'},{generation:'0123'},
      {size:10},{sha256:'a'.repeat(64)}])assert.throws(()=>bindScopedUploadFlowObjectObservation(x.plan,{...row,...change}));
  }
});
test('actual existing owned metadata observer consumes current dynamic scope without creation credit',()=>{
  const x=fixture(),lines=[],storage={},bucket={name:x.source.bucket,parent:storage};let dispatched=0;
  const before={bucket:x.source.bucket,name:x.source.path,generation:'123',metageneration:'1',size:'9',contentType:x.source.contentType,
    cacheControl:x.source.cacheControl,metadata:{palUploadAuthorization:x.plan.request.authorizationId,palSecurityStatus:'quarantine'}};
  const after={...before,metageneration:'2',metadata:{...x.source.metadata}};
  class File{request_(raw,callback){dispatched++;callback(null,after,{syntheticResponse:true});}}
  const file=new File();Object.assign(file,{bucket,storage,name:x.source.path,generation:123,baseUrl:'/o',id:encodeURIComponent(x.source.path)});
  const binding=bindUploadFlowOwnedFileRequests({plan:x.plan,kind:'metadata',before,file,FileType:File,bucket,storage,
    expectedRequest:File.prototype.request_,journal:line=>{lines.push(JSON.parse(line));return true;}});
  file.request_({method:'PATCH',uri:'',qs:{generation:123},json:{cacheControl:x.source.cacheControl,metadata:{...x.source.metadata}}},
    (error,body)=>{assert.equal(error,null);assert.equal(body,after);});
  const receipt=binding.take();assert.equal(receipt.sourceGeneration,'123');assert.equal(receipt.metageneration,'2');
  assert.equal(receipt.ownershipCredit,false);assert.equal(dispatched,1);assert.equal(lines.length,2);
  assert.equal(lines[0].object.path,x.source.path);assert.equal(Object.hasOwn(file,'request_'),false);
  assert.equal(lines[0].requestSha256,sha({method:'PATCH',uri:'o/'+encodeURIComponent(x.source.path),qs:{generation:123},
    json:{cacheControl:x.source.cacheControl,metadata:{...x.source.metadata}}}));
  assert.equal(lines[1].responseSha256,sha(after));
  assert.deepEqual(Object.keys(lines[0]),['version','kind','object','request','sourceGeneration','previousMetageneration',
    'conditionalCreateObserved','conditionalMetadataObserved','requestSha256']);
  assert.deepEqual(Object.keys(lines[1]),['version','kind','request','object','sourceGeneration','metageneration','ownershipCredit','cleanupReady','responseSha256']);
});
test('existing rewrite observer/readback policies consume current filename and quarantine identity',()=>{
  const x=fixture(),lines=[];let dispatched=0;
  const witness=createUploadFlowRewriteClosureCandidate({plan:x.plan,source:x.identity,journal:line=>{lines.push(JSON.parse(line));return true;},
    request:(request,callback)=>{dispatched++;assert.deepEqual(request,x.request);callback(null,x.response);}});
  witness.begin();witness.invoke(x.request,(error,response)=>{assert.equal(error,null);assert.equal(response,x.response);});
  const receipt=witness.take();assert.equal(dispatched,1);assert.equal(lines.length,2);
  assert.equal(lines[0].requestSha256,sha(x.request));assert.equal(lines[1].responseSha256,sha(x.response));
  assert.deepEqual(Object.keys(lines[0]),['version','kind','source','destination','sourceGeneration','sourceMetageneration','destinationIfGenerationMatch','requestSha256']);
  assert.deepEqual(Object.keys(lines[1]),['version','kind','request','destination','responseSha256']);
  assert.equal(checkUploadFlowCopyReadback(x.plan,{receipt,source:x.source,destination:x.destination,
    sourceBytes:Buffer.from('%PDF-test'),destinationBytes:Buffer.from('%PDF-test')}).contentAndVersionsMatch,true);
  assert.equal(receipt.ownershipCredit,false);assert.equal(receipt.cleanupReady,false);
  const wrong=structuredClone(x.request);wrong.json.metadata.palInitialScanObjectPath=initialScanPath(x.plan.request.authorizationId,'synthetic.pdf');
  assert.throws(()=>checkUploadFlowRewriteRequest(x.plan,{source:x.identity,request:wrong}));
});
test('existing owned readback consumes both current dynamic paths with bounded synthetic streams',async()=>{
  for(const index of [0,1]){
    const x=fixture(),object=x.plan.objects[index],storage={},bucket={name:object.bucket,parent:storage};let gets=0,reads=0;
    const row=index?x.destination:x.source;
    class File{
      async getMetadata(){gets++;return [{...row,name:object.path,size:'9'}];}
      createReadStream(options){reads++;assert.deepEqual(options,{start:0,end:8});return Readable.from([Buffer.from('%PDF-test')]);}
    }
    const file=new File();Object.assign(file,{bucket,storage,name:object.path,baseUrl:'/o',id:encodeURIComponent(object.path),generation:Number(row.generation)});
    const binding=bindUploadFlowOwnedReadback({plan:x.plan,index,file,FileType:File,bucket,storage,generation:row.generation,metageneration:row.metageneration,
      expectedGetMetadata:File.prototype.getMetadata,expectedCreateReadStream:File.prototype.createReadStream});
    const reply=await binding.read();assert.equal(reply.snapshot.path,object.path);assert.equal(reply.bytes.toString(),'%PDF-test');
    assert.equal(reply.ownershipCredit,false);assert.equal(gets,2);assert.equal(reads,1);binding.close();
  }
});
test('changed paths, old filename, wrong generation/content/metadata cannot confirm current copy',()=>{
  const x=fixture(),receipt={version:1,request:1,sourceGeneration:'123',sourceMetageneration:'2',destination:{...x.response.resource},ownershipCredit:false,cleanupReady:false};
  for(const mutate of [o=>o.destination.path+='-other',o=>o.destination.metadata.palInitialScanObjectPath+='-other',o=>o.source.generation='124',
    o=>o.receipt.destination.metageneration='2',o=>o.destinationBytes[0]=0,o=>o.source.metadata.palUploadAuthorization='other-grant']){
    const observation={receipt:structuredClone(receipt),source:structuredClone(x.source),destination:structuredClone(x.destination),
      sourceBytes:Buffer.from('%PDF-test'),destinationBytes:Buffer.from('%PDF-test')};mutate(observation);
    assert.throws(()=>checkUploadFlowCopyReadback(x.plan,observation));
  }
});
test('legacy mutation/rewrite journal rows retain their exact prior schemas without new digest fields',()=>{
  const legacy=uploadMutationFixture(),lines=[];
  const mutation=createUploadFlowMutationWitness({plan:legacy.plan,kind:'metadata',before:legacy.patch.before,
    journal:line=>{lines.push(JSON.parse(line));return true;},request:(_request,callback)=>callback(null,legacy.patch.response)});
  mutation.invoke(legacy.patch.request,error=>assert.equal(error,null));mutation.take();
  assert.deepEqual(Object.keys(lines[0]),['version','kind','object','request','sourceGeneration','previousMetageneration','conditionalCreateObserved','conditionalMetadataObserved']);
  assert.deepEqual(Object.keys(lines[1]),['version','kind','request','object','sourceGeneration','metageneration','ownershipCredit','cleanupReady']);
  const rewrite=uploadRewriteFixture(),copyLines=[];
  const witness=createUploadFlowRewriteClosureCandidate({plan:rewrite.plan,source:rewrite.source,
    journal:line=>{copyLines.push(JSON.parse(line));return true;},request:(_request,callback)=>callback(null,rewrite.response)});
  witness.begin();witness.invoke(rewrite.options,error=>assert.equal(error,null));witness.take();
  assert.deepEqual(Object.keys(copyLines[0]),['version','kind','source','destination','sourceGeneration','sourceMetageneration','destinationIfGenerationMatch']);
  assert.deepEqual(Object.keys(copyLines[1]),['version','kind','request','destination']);
});
