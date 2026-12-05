import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {buildUploadRewriteClosureCandidate} from '../tools/package6-upload-flow-runtime-rewrite-closure-candidate.mjs';
import {checkUploadFlowRewriteRequest,checkUploadFlowRewriteCompletion} from '../tools/package6-upload-flow-runtime-copy-contract.mjs';
import {uploadRewriteFixture} from './helpers/package6-upload-mutation-fixture.mjs';
function make(hooks={}){
  const built=buildUploadRewriteClosureCandidate(),f=uploadRewriteFixture();let calls=0,complete;
  // Evaluate ONLY this local candidate with explicit local-policy/builtin ports.
  // Never evaluates retained SDK source or imports its dependency graph.
  const factory=new Function('checkUploadFlowRewriteRequest','checkUploadFlowRewriteCompletion','isDeepStrictEqual',
    built.source.replace(/^import .*;\r?\n/gm,'').replace('export function createUploadFlowRewriteClosureCandidate','function createUploadFlowRewriteClosureCandidate')
    +'\nreturn createUploadFlowRewriteClosureCandidate;')(checkUploadFlowRewriteRequest,checkUploadFlowRewriteCompletion,isDeepStrictEqual);
  const witness=factory({plan:f.plan,source:f.source,journal:line=>hooks.journal?.(line)??true,
    request:(request,callback)=>{calls++;complete=callback;return hooks.request?hooks.request(request,callback):'same-handle';}});
  return {...f,built,witness,calls:()=>calls,complete:(...args)=>complete(...args)};
}
test('isolated closure candidate pins exact unchanged original and rejects source drift without native credit',()=>{
  const f=make();assert.equal(f.calls(),0);assert.equal(f.built.manifest.closureChecksAdded,2);
  assert.equal(f.built.manifest.pendingOriginalModified,false);assert.equal(f.built.manifest.adopted,false);assert.equal(f.built.manifest.nativeQualified,false);
  const raw=fs.readFileSync(new URL('../tools/package6-upload-flow-runtime-rewrite-witness.mjs',import.meta.url));
  assert.throws(()=>buildUploadRewriteClosureCandidate(()=>Buffer.concat([raw,Buffer.from('\n')])));
});
test('corrected model preserves one raw response return handle and exact request association',()=>{
  const f=make();f.witness.begin();let received;
  assert.equal(f.witness.invoke(f.options,(error,response)=>{assert.equal(error,null);received=response;}),'same-handle');
  f.complete(null,f.response);assert.equal(received,f.response);assert.equal(f.calls(),1);
  const receipt=f.witness.take();assert.equal(receipt.sourceGeneration,'123');assert.equal(receipt.destination.generation,'456');
  assert.equal(receipt.ownershipCredit,false);assert.equal(receipt.cleanupReady,false);
});
test('cancel during prewrite journal denies before dispatch and cannot resume through begin or invoke',()=>{
  const f=make({journal:()=>{f.witness.cancel();return true;}});f.witness.begin();
  assert.throws(()=>f.witness.invoke(f.options,()=>assert.fail('consumer must not run')));assert.equal(f.calls(),0);
  assert.equal(f.witness.diagnostic().closed,true);assert.equal(f.witness.diagnostic().unsafe,true);
  assert.throws(()=>f.witness.begin());assert.throws(()=>f.witness.invoke(f.options,()=>{}));assert.equal(f.calls(),0);
});
test('cancel during response journaling or a consumer failure cannot yield a captured receipt',()=>{
  const f=make({journal:line=>{if(JSON.parse(line).kind==='OBSERVED_REWRITE_RESPONSE')assert.throws(()=>f.witness.cancel());return true;}});
  f.witness.begin();let seen;f.witness.invoke(f.options,error=>seen=error);f.complete(null,f.response);
  assert.equal(seen.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>f.witness.take());
  const primary=Error('PRIVATE consumer'),g=make({request:(_request,callback)=>callback(null,g.response)});g.witness.begin();
  assert.throws(()=>g.witness.invoke(g.options,()=>{throw primary;}),e=>e===primary);assert.throws(()=>g.witness.take());
});
test('existing precondition continuation malformed response and late-callback denials stay strict',()=>{
  const bad=make();bad.witness.begin();bad.options.qs.ifGenerationMatch=1;assert.throws(()=>bad.witness.invoke(bad.options,()=>{}));assert.equal(bad.calls(),0);
  for(const mutate of [r=>r.rewriteToken='CONTINUATION',r=>r.resource.generation='0',r=>r.done=false]){
    const f=make();mutate(f.response);f.witness.begin();let error;f.witness.invoke(f.options,e=>error=e);f.complete(null,f.response);
    assert.equal(error.code,'P6_UPLOAD_REWRITE_WITNESS_DENIED');assert.throws(()=>f.witness.take());
  }
  const late=make();late.witness.begin();late.witness.invoke(late.options,()=>{});late.complete(null,late.response);late.witness.take();
  late.complete(null,late.response);assert.equal(late.witness.diagnostic().unsafe,true);
});
