import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
import {createUploadFlowRewriteWitness} from '../tools/package6-upload-flow-runtime-rewrite-witness.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(date){const millis=+date,seconds=Math.floor(millis/1000);return new Timestamp(seconds,(millis-seconds*1000)*1000000);}}
function fixture({journal=()=>true}={}){
  const plan=prepareUploadFlowRuntimePlan({owner:'p6upload-'+'d'.repeat(32),nowMillis:1000000,Timestamp});
  const source={...plan.objects[0],generation:'123',metageneration:'2',size:9,contentType:'application/pdf',sha256:plan.expectedBytes.sha256};
  const metadata=initialScanMetadata({authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',name:'synthetic.pdf',
    originalIdentity:{path:source.path,generation:'123',size:9,contentType:source.contentType,sha256:source.sha256}});
  const destination=plan.objects[1],options={method:'POST',uri:`/o/${encodeURIComponent(source.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`,
    qs:{sourceGeneration:123,ifGenerationMatch:0},json:{contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',metadata:{...metadata}},headers:{}};
  const response={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,name:destination.path,generation:'456',metageneration:'1',size:'9',contentType:'application/pdf',etag:'unprojected provider field'}};
  const lines=[],calls=[];let callback;
  const witness=createUploadFlowRewriteWitness({plan,source,journal:line=>{lines.push(line);return journal(line);},request:(request,cb)=>{calls.push(request);callback=cb;return 'same-native-handle';}});
  return {witness,options,response,lines,calls,complete:(...args)=>callback(...args)};
}
test('one injected request binds the same raw completion after prewrite journal and never grants cleanup',()=>{
  const f=fixture();assert.equal(f.calls.length,0);f.witness.begin();let received;
  assert.equal(f.witness.invoke(f.options,(error,response)=>{assert.equal(error,null);received=response;}),'same-native-handle');
  assert.equal(f.lines.length,1);assert.equal(f.calls.length,1);f.complete(null,f.response);assert.equal(received,f.response);
  const receipt=f.witness.take();assert.equal(receipt.destination.metageneration,'1');assert.equal(receipt.request,1);assert.equal(receipt.ownershipCredit,false);assert.equal(receipt.cleanupReady,false);
  assert.equal(f.lines.length,2);assert.ok(Object.isFrozen(receipt.destination));assert.throws(()=>f.witness.invoke(f.options,()=>{}));
});
test('journal uncertainty or reentry blocks dispatch; continuations fail before the SDK consumer can recurse',()=>{
  const bad=fixture({journal:()=>Promise.resolve(true)});bad.witness.begin();assert.throws(()=>bad.witness.invoke(bad.options,()=>{}));assert.equal(bad.calls.length,0);
  let reentrant;const f=fixture({journal:()=>{assert.throws(()=>reentrant.invoke(f.options,()=>{}));return true;}});reentrant=f.witness;f.witness.begin();
  assert.throws(()=>f.witness.invoke(f.options,()=>{}));assert.equal(f.calls.length,0);
  const continuation=fixture();continuation.witness.begin();let result;
  continuation.witness.invoke(continuation.options,error=>result=error);continuation.response.rewriteToken='must-not-recurse';continuation.complete(null,continuation.response);
  assert.equal(result.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.equal(continuation.calls.length,1);assert.throws(()=>continuation.witness.take());
});
test('RPC failure, late duplicate callback, pending closure and malformed responses cannot yield ownership receipt',()=>{
  const provider=fixture();provider.witness.begin();const original=Error('synthetic provider failure');let seen;
  provider.witness.invoke(provider.options,error=>seen=error);provider.complete(original);assert.equal(seen,original);assert.throws(()=>provider.witness.take());
  const pending=fixture();pending.witness.begin();pending.witness.invoke(pending.options,()=>{});assert.throws(()=>pending.witness.cancel());
  pending.complete(null,pending.response);assert.throws(()=>pending.witness.take());
  const late=fixture();late.witness.begin();let calls=0;late.witness.invoke(late.options,()=>calls++);late.complete(null,late.response);late.complete(null,late.response);
  assert.equal(calls,1);assert.throws(()=>late.witness.take());
  const malformed=fixture();malformed.witness.begin();malformed.witness.invoke(malformed.options,error=>assert.equal(error.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED'));
  delete malformed.response.resource.metageneration;malformed.complete(null,malformed.response);assert.throws(()=>malformed.witness.take());
});

test('consumer errors preserve their primary identity and response-journal failure cannot leave a successful receipt',()=>{
  const f=fixture();f.witness.begin();const primary=Error('synthetic consumer failure');
  f.witness.invoke(f.options,()=>{throw primary;});assert.throws(()=>f.complete(null,f.response),error=>error===primary);assert.throws(()=>f.witness.take());
  let append=0;const failed=fixture({journal:()=>++append===1});failed.witness.begin();let result;
  failed.witness.invoke(failed.options,error=>result=error);failed.complete(null,failed.response);
  assert.equal(result.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>failed.witness.take());assert.equal(failed.calls.length,1);
});

test('journal callback cannot change a validated request or reintroduce continuation into the raw response',()=>{
  let f;f=fixture({journal:line=>{if(JSON.parse(line).kind==='PLANNED_REWRITE'){f.options.method='DELETE';f.options.qs.ifGenerationMatch=9;}return true;}});
  f.witness.begin();f.witness.invoke(f.options,()=>{});
  assert.equal(f.calls[0].method,'POST');assert.equal(f.calls[0].qs.ifGenerationMatch,0);
  let g;g=fixture({journal:line=>{if(JSON.parse(line).kind==='OBSERVED_REWRITE_RESPONSE')g.response.rewriteToken='late-continuation';return true;}});
  g.witness.begin();let result;g.witness.invoke(g.options,error=>result=error);g.complete(null,g.response);
  assert.equal(result?.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>g.witness.take());
});

test('inherited continuation and response-journal content/version drift deny before the SDK sees success',()=>{
  const inherited=fixture();inherited.witness.begin();let result;
  inherited.witness.invoke(inherited.options,error=>result=error);Object.setPrototypeOf(inherited.response,{rewriteToken:'inherited-continuation'});inherited.complete(null,inherited.response);
  assert.equal(result?.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>inherited.witness.take());
  let f;f=fixture({journal:line=>{if(JSON.parse(line).kind==='OBSERVED_REWRITE_RESPONSE')f.response.resource.metageneration='2';return true;}});
  f.witness.begin();f.witness.invoke(f.options,error=>result=error);f.complete(null,f.response);
  assert.equal(result?.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>f.witness.take());
});
