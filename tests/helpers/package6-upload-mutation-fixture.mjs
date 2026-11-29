// Shared synthetic projections only; no SDK/transport, objects or file IO.
import {prepareUploadFlowRuntimePlan} from '../../tools/package6-upload-flow-runtime-plan.mjs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../../functions-public-intake/initial-scan-policy.js');
class Timestamp{constructor(seconds,nanoseconds){Object.assign(this,{seconds,nanoseconds});}static fromDate(d){const ms=+d,s=Math.floor(ms/1000);return new Timestamp(s,(ms-s*1000)*1000000);}}
export function uploadMutationFixture({plan:providedPlan}={}){
  const plan=providedPlan??prepareUploadFlowRuntimePlan({owner:'p6upload-'+'c'.repeat(32),nowMillis:1000000,Timestamp}),original=plan.objects[0];
  const metadata={palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'},cacheControl='private, no-store, max-age=0';
  const body={bucket:original.bucket,name:original.path,generation:'123',metageneration:'1',size:'9',contentType:'application/pdf',cacheControl,metadata};
  const create={kind:'create',before:null,request:{method:'POST',uri:`https://storage.googleapis.com/upload/storage/v1/b/${original.bucket}/o`,
    qs:{uploadType:'multipart',name:original.path,ifGenerationMatch:0},metadata:{contentType:'application/pdf',cacheControl,metadata:{...metadata}}},response:structuredClone(body)};
  const final={...metadata,palSha256:plan.expectedBytes.sha256};
  const patch={kind:'metadata',before:structuredClone(body),request:{method:'PATCH',uri:`o/${encodeURIComponent(original.path)}`,qs:{generation:123},json:{cacheControl,metadata:{...final}}},
    response:{...structuredClone(body),metageneration:'2',metadata:{...final}}};
  return {plan,create,patch};
}

export function uploadRewriteFixture(options){
  const {plan}=uploadMutationFixture(options),source={...plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256};
  const destination=plan.objects[1],metadata=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,
    folder:'payrollIdUploads',name:'synthetic.pdf',originalIdentity:{path:source.path,generation:source.generation,size:9,contentType:source.contentType,sha256:source.sha256}});
  return {plan,source,options:{method:'POST',uri:`/o/${encodeURIComponent(source.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata},headers:{}},
    response:{kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,name:destination.path,
      generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'}}};
}
