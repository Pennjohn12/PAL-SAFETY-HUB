import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {inspectUploadOwnedDeleteSource,prepareUploadOwnedDeleteRequests,checkUploadOwnedDeleteInvocation,checkUploadOwnedDeleteRequest} from '../tools/package6-upload-flow-runtime-delete-contract.mjs';
class Stamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(d){const m=d.getTime(),s=Math.floor(m/1000);return new Stamp(s,(m-s*1000)*1000000);}}
function fixture(){const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'a'.repeat(32),nowMillis:1000,Timestamp:Stamp});return {plan,observations:plan.objects.map((row,i)=>({...row,generation:i?'456':'123',metageneration:i?'1':'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256}))};}
test('exact retained delete source and two-object request plan retain every generation condition without granting cleanup',()=>{
  const seam=inspectUploadOwnedDeleteSource();assert.equal(seam.optionsAreTopLevel,true);assert.equal(seam.responseAloneProvesAbsence,false);assert.equal(seam.cleanupReady,false);
  const f=fixture(),candidate=prepareUploadOwnedDeleteRequests(f.plan,f.observations);
  for(const index of [0,1]){const row=candidate.requests[index],result=checkUploadOwnedDeleteRequest(candidate,index,{...row.request,retryAuto:false});assert.equal(result.requestShapeMatched,true);assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);assert.equal(result.executionReady,false);assert.equal(checkUploadOwnedDeleteInvocation(candidate,index,{options:{...row.callOptions},retryAuto:false}).callShapeMatched,true);}
  assert.equal(seam.ignoreNotFoundRemovedBeforeRequest,true);assert.equal(seam.requiresCallAndRequestChecks,true);
  assert.equal(Object.hasOwn(candidate,'delete'),false);assert.equal(Object.isFrozen(candidate.requests[0].request.qs),true);
});
test('missing preconditions, retry, wrong method/path/version/body or unminted plan never admit a deletion request',()=>{
  const f=fixture(),candidate=prepareUploadOwnedDeleteRequests(f.plan,f.observations),original={...candidate.requests[0].request,retryAuto:false};
  for(const mutate of [r=>delete r.qs.ifMetagenerationMatch,r=>delete r.qs.ifGenerationMatch,r=>r.qs.ifGenerationMatch++,r=>r.qs.ifMetagenerationMatch++,r=>r.qs.generation++,r=>r.method='POST',r=>r.uri+='other',r=>r.retryAuto=true,r=>r.ignoreNotFound=true]){const row=structuredClone(original);mutate(row);assert.throws(()=>checkUploadOwnedDeleteRequest(candidate,0,row),/P6_UPLOAD_DELETE_CONTRACT_DENIED/);}
  assert.throws(()=>checkUploadOwnedDeleteRequest(structuredClone(candidate),0,original),/P6_UPLOAD_DELETE_CONTRACT_DENIED/);
  // These stripped original call options are independently constrained, not
  // inferred from an identical downstream request after the SDK removed them.
  for(const options of [{...candidate.requests[0].callOptions,ignoreNotFound:true},{ifGenerationMatch:123},{...candidate.requests[0].callOptions,ifMetagenerationMatch:3}])assert.throws(()=>checkUploadOwnedDeleteInvocation(candidate,0,{options,retryAuto:false}),/P6_UPLOAD_DELETE_CONTRACT_DENIED/);
});
test('changed declared identity, lossy versions, swapped paths, accessors and retained source drift refuse',()=>{
  for(const mutate of [r=>r[0].path+='other',r=>r[1].bucket+='other',r=>r[0].sha256='0'.repeat(64),r=>r.reverse(),r=>r[0].metageneration='9007199254740993',r=>r[0].generation='01']){const f=fixture();mutate(f.observations);assert.throws(()=>prepareUploadOwnedDeleteRequests(f.plan,f.observations),/P6_UPLOAD_/);}
  const f=fixture();let touched=false;Object.defineProperty(f.observations[0],'metageneration',{enumerable:true,get(){touched=true;return '2';}});assert.throws(()=>prepareUploadOwnedDeleteRequests(f.plan,f.observations));assert.equal(touched,false);
  assert.throws(()=>inspectUploadOwnedDeleteSource(()=>Buffer.from('changed source')),/P6_UPLOAD_DELETE_CONTRACT_DENIED/);
});
