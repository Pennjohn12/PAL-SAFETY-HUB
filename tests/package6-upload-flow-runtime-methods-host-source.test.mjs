import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadOwnedMethodsHostSource} from '../tools/package6-upload-flow-runtime-methods-host-source.mjs';
test('combined host source preserves reviewed limits and tool guards without importing or executing native child',()=>{
  const built=buildUploadOwnedMethodsHostSource(),child=built.files['package6-upload-flow-runtime-methods-check.mjs'],runner=built.files['package6-upload-flow-runtime-methods-run.ps1'];
  new vm.SourceTextModule(child);assert.equal(built.manifest.methods,5);assert.equal(built.manifest.injectedReplies,4);assert.equal(built.manifest.storageRpc,false);assert.equal(built.manifest.executionReady,false);
  assert.equal(built.manifest.sourceInputs.length,7);assert.match(child,/await qualifyUploadOwnedMethods/);
  assert.match(child,/METHOD_CASES_5\|INTERCEPTED_REPLIES_4\|STREAM_BYTES_9/);
  assert.match(runner,/362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139/);
  assert.doesNotMatch(runner,/2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233/);
  assert.match(runner,/ApprovedP6UploadMethodsSdkCheck/);assert.match(runner,/METHOD_CASES_5\\\|INTERCEPTED_REPLIES_4\\\|STREAM_BYTES_9/);
  assert.match(built.files['package6-upload-flow-runtime-methods-proof.ps1'],/pal-p6-upload-methods-sdk-r01/);
});
test('base source drift fails preparation instead of inheriting an older native qualification',()=>{
  assert.throws(()=>buildUploadOwnedMethodsHostSource(name=>{const b=fs.readFileSync(new URL('../tools/'+name,import.meta.url));return name.endsWith('storage-closure-check.mjs')?Buffer.concat([b,Buffer.from('\n')]):b;}));
});
test('new fixed method stages remain sanitized separately from closure and unknown provider text never leaks',()=>{
  const child=buildUploadOwnedMethodsHostSource().files['package6-upload-flow-runtime-methods-check.mjs'];
  const begin=child.indexOf('export function providerFailureOutput('),end=child.indexOf('\nif(process.argv[1]',begin);
  const format=new Function(child.slice(begin,end).replace('export ','')+'\nreturn providerFailureOutput;')();
  assert.equal(format('QUALIFICATION',Error('P6_UPLOAD_OWNED_METHOD_PRIMARY_CREATE|CLOSURE_FAILED')),'P6_UPLOAD_METHODS_FAIL|QUALIFICATION|P6_UPLOAD_OWNED_METHOD_PRIMARY_CREATE|CLOSURE_FAILED');
  assert.equal(format('QUALIFICATION',Error('PRIVATE raw provider data')),'P6_UPLOAD_METHODS_FAIL|QUALIFICATION');
  const error={};let touched=0;Object.defineProperty(error,'message',{get(){touched++;return 'PRIVATE';}});format('QUALIFICATION',error);assert.equal(touched,0);
});
test('historical saved host stays pinned while changed qualifier invalidates current regeneration without deleting evidence',()=>{
  const built=buildUploadOwnedMethodsHostSource();
  const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
  for(const [name,pin]of [['package6-upload-flow-runtime-methods-check.mjs','5de59e8bc80356204786f2f6ce40a32e06a885ab8bb5054cf84f481c05427033'],
    ['package6-upload-flow-runtime-methods-proof.ps1','a60a50227ca46a472c8444f737e2d87b07d406bd61fc3ed6c6b18f41ea08c991'],
    ['package6-upload-flow-runtime-methods-run.ps1','5df3fb3334cb9c3c09bc8dd3a40dcf0aa4ff685179213dd7665c5c53b9e45536']])assert.equal(hash(fs.readFileSync(new URL('../tools/'+name,import.meta.url))),pin);
  const qualifier=built.manifest.sourceInputs.find(row=>row.path==='tools/package6-upload-flow-runtime-owned-method-qualifier.mjs');
  assert.ok(qualifier);assert.equal(qualifier.sha256,hash(fs.readFileSync(new URL('../tools/package6-upload-flow-runtime-owned-method-qualifier.mjs',import.meta.url))));
  assert.notEqual(qualifier.sha256,'e92407a73a29d9bed65a2a35316ede2447646a3a0c40b9985de1a8988f27232c');
  assert.notEqual(hash(built.files['package6-upload-flow-runtime-methods-run.ps1']),'5df3fb3334cb9c3c09bc8dd3a40dcf0aa4ff685179213dd7665c5c53b9e45536');
  // Existence is no longer a preparation invariant after an approved invocation.
  // Never delete RUN_STARTED/evidence to satisfy a source-model assertion.
  const receipt=JSON.parse(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_6_METHODS_REVIEWED_TOOL_APPROVAL_2026_11_06.json',import.meta.url)));
  assert.equal(receipt.executed,true);assert.equal(receipt.result.approvalConsumed,true);
  assert.equal(fs.readFileSync(new URL('file:///'+built.manifest.root+'/RUN_STARTED')).length,1);
  assert.equal(built.manifest.executed,false);assert.equal(built.manifest.executionReady,false);
});
