import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
import {createUploadFlowRewriteWitness} from '../tools/package6-upload-flow-runtime-rewrite-witness.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(date){const millis=+date,seconds=Math.floor(millis/1000);return new Timestamp(seconds,(millis-seconds*1000)*1000000);}}
function fixture(){
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'e'.repeat(32),nowMillis:1000000,Timestamp});
  const source={...plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',
    metadata:{palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine',palSha256:plan.expectedBytes.sha256}};
  const destination={...plan.objects[1],generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',
    metadata:{...initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
      originalIdentity:{path:source.path,generation:source.generation,size:source.size,contentType:source.contentType,sha256:plan.expectedBytes.sha256}})}};
  const receipt={version:1,request:1,sourceGeneration:'123',sourceMetageneration:'2',destination:{bucket:destination.bucket,name:destination.path,generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'},ownershipCredit:false,cleanupReady:false};
  return {plan,observation:{receipt,source,destination,sourceBytes:Buffer.from(plan.expectedBytes.utf8),destinationBytes:Buffer.from(plan.expectedBytes.utf8)}};
}
test('known bytes plus both source and destination versions/metadata match without conferring ownership or cleanup',()=>{
  const f=fixture();assert.deepEqual(checkUploadFlowCopyReadback(f.plan,f.observation),{contentAndVersionsMatch:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
});
test('source/destination generation, metageneration, mapping and contents drift all refuse',()=>{
  const mutations=[o=>o.source.generation='124',o=>o.source.metageneration='3',o=>o.destination.generation='457',o=>o.destination.metageneration='2',
    o=>o.destination.path+='other',o=>o.source.bucket='other',o=>o.destinationBytes[0]=0,o=>o.sourceBytes[0]=0,o=>o.destination.size=10,
    o=>o.source.cacheControl='public',o=>o.destination.metadata.palOriginalGeneration='124',o=>o.source.metadata.palSha256='a'.repeat(64),
    o=>o.destination.metadata.extra='unexpected',o=>o.source.metageneration+='\n',o=>o.destination.generation='9007199254740993'];
  for(const mutate of mutations){const f=fixture();mutate(f.observation);assert.throws(()=>checkUploadFlowCopyReadback(f.plan,f.observation),/P6_UPLOAD_/);}
});
test('missing/malformed receipt, accessors and claimed cleanup authority cannot turn a content match into ownership',()=>{
  for(const mutate of [o=>o.receipt=null,o=>delete o.receipt.sourceMetageneration,o=>o.receipt.request=2,o=>o.receipt.ownershipCredit=true,
    o=>o.receipt.cleanupReady=true,o=>o.destinationBytes='not bytes',o=>o.receipt.destination.name+='different']){
    const f=fixture();mutate(f.observation);assert.throws(()=>checkUploadFlowCopyReadback(f.plan,f.observation),/P6_UPLOAD_/);
  }
  const f=fixture();let touched=0;Object.defineProperty(f.observation.destination,'generation',{enumerable:true,get(){touched++;return '456';}});
  assert.throws(()=>checkUploadFlowCopyReadback(f.plan,f.observation));assert.equal(touched,0);
});

test('actual injected rewrite witness composes with independent content readback without implying native creation',()=>{
  const f=fixture(),o=f.observation,identity={bucket:o.source.bucket,path:o.source.path,generation:o.source.generation,metageneration:o.source.metageneration,
    size:o.source.size,contentType:o.source.contentType,sha256:f.plan.expectedBytes.sha256};
  const options={method:'POST',uri:`/o/${encodeURIComponent(identity.path)}/rewriteTo/b/${o.destination.bucket}/o/${encodeURIComponent(o.destination.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:identity.contentType,cacheControl:o.source.cacheControl,metadata:{...o.destination.metadata}},headers:{}};
  const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{...o.receipt.destination}};
  let dispatched=0,received=0;const witness=createUploadFlowRewriteWitness({plan:f.plan,source:identity,journal:()=>true,
    request:(_options,callback)=>{dispatched++;callback(null,response);}});
  witness.begin();witness.invoke(options,(error,raw)=>{assert.equal(error,null);assert.equal(raw,response);received++;});
  o.receipt=witness.take();assert.equal(dispatched,1);assert.equal(received,1);
  const result=checkUploadFlowCopyReadback(f.plan,o);assert.equal(result.contentAndVersionsMatch,true);assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);
  o.destination.metageneration='2';assert.throws(()=>checkUploadFlowCopyReadback(f.plan,o));
});
