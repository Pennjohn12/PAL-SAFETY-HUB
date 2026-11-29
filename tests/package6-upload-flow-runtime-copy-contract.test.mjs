import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {checkUploadFlowRewriteRequest,checkUploadFlowRewriteCompletion} from '../tools/package6-upload-flow-runtime-copy-contract.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(date){const millis=+date,seconds=Math.floor(millis/1000);return new Timestamp(seconds,(millis-seconds*1000)*1000000);}}
function fixture(){
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'c'.repeat(32),nowMillis:1000000,Timestamp});
  const source={...plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256};
  const metadata=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
    originalIdentity:{path:source.path,generation:'123',size:9,contentType:source.contentType,sha256:source.sha256}});
  const destination=plan.objects[1],request={method:'POST',uri:`/o/${encodeURIComponent(source.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{...metadata}},headers:{}};
  const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,name:destination.path,generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'}};
  return {plan,source,request,response};
}
test('exact SDK rewrite seam accepts bounded generation/absent destination request without ownership credit',()=>{
  const f=fixture();assert.deepEqual(checkUploadFlowRewriteRequest(f.plan,{source:f.source,request:f.request}),{requestShapeMatched:true,ownershipCredit:false,cleanupReady:false});
  assert.deepEqual(checkUploadFlowRewriteCompletion(f.plan,{response:f.response}),{completionShapeMatched:true,ownershipCredit:false,cleanupReady:false});
});
test('wrong or absent preconditions, generation, route, metadata and unexpected headers reject',()=>{
  const changes=[f=>delete f.request.qs.ifGenerationMatch,f=>delete f.request.qs.sourceGeneration,f=>f.request.qs.ifGenerationMatch=1,
    f=>f.request.qs.sourceGeneration=124,f=>f.request.qs.rewriteToken='continuation',f=>f.request.uri+='/other',f=>f.request.method='DELETE',
    f=>f.request.json.metadata.palOriginalGeneration='124',f=>f.request.headers.Authorization='NEVER_A_REAL_TOKEN',f=>f.source.metageneration='0',f=>f.source.generation='9007199254740993'];
  for(const change of changes){const f=fixture();change(f);assert.throws(()=>checkUploadFlowRewriteRequest(f.plan,{source:f.source,request:f.request}),/P6_UPLOAD_/);}
  const f=fixture();let touched=0;Object.defineProperty(f.request.qs,'sourceGeneration',{enumerable:true,get(){touched++;return 123;}});
  assert.throws(()=>checkUploadFlowRewriteRequest(f.plan,{source:f.source,request:f.request}));assert.equal(touched,0);
});
test('partial/continuing rewrite, handle/void reply and invalid object versions cannot claim completion',()=>{
  for(const change of [f=>f.response.done=false,f=>f.response.rewriteToken='continuation',f=>f.response.totalBytesRewritten='8',f=>f.response.resource.bucket='wrong',
    f=>f.response.resource.name+='other',f=>f.response.resource.generation='0',f=>delete f.response.resource.metageneration,f=>f.response.resource.metageneration+='\n',f=>f.response=undefined,
    f=>f.response={name:f.plan.objects[1].path}]){
    const f=fixture();change(f);assert.throws(()=>checkUploadFlowRewriteCompletion(f.plan,{response:f.response}),/P6_UPLOAD_COPY_OBSERVATION_DENIED/);
  }
});
