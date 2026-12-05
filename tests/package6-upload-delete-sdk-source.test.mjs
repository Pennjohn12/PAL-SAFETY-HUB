import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildUploadDeleteSdkSource} from '../tools/package6-upload-delete-sdk-source.mjs';
import {providerFailureOutput} from '../tools/package6-upload-delete-sdk-check.mjs';

test('r02 sanitizer preserves each fixed assertion and rejects arbitrary diagnostic payloads without entering main',()=>{
  for(const code of ['AUTH_CONTEXT','REQUEST_KEYS','REQUEST_TARGET','HEADER_KEYS','HEADER_VALUE','HEADER_TOKEN','HEADER_ASSOCIATION','QUERY','METHOD','CALLBACK_DELIVERY']){
    const message='P6_UPLOAD_DELETE_PRIMARY_SOURCE_DELETE|CLOSURE_PASS|ASSERTION_'+code;
    assert.equal(providerFailureOutput('QUALIFICATION',Error(message)),'P6_UPLOAD_DELETE_FAIL|QUALIFICATION|'+message);
  }
  for(const error of [Error('PRIVATE provider error'),Error('P6_UPLOAD_DELETE_PRIMARY_SOURCE_DELETE|CLOSURE_PASS|ASSERTION_HEADER_KEYS\nPRIVATE'),
    {get message(){assert.fail('Accessor diagnostics must not be invoked');}}])assert.equal(providerFailureOutput('QUALIFICATION',error),'P6_UPLOAD_DELETE_FAIL|QUALIFICATION');
});
test('new source derivative binds only delete qualifier and keeps reviewed one-attempt source/tool/load/process guards',()=>{
  const built=buildUploadDeleteSdkSource();assert.equal(built.executed,false);assert.equal(built.executionReady,false);
  assert.equal(built.added.length,3);assert.equal(built.files.length,3);
  for(const [name,value]of [['check.mjs',built.child],['proof.ps1',built.proof],['run.ps1',built.runner]]){
    const row=built.files.find(row=>row.path.endsWith(name));assert.equal(row.bytes,Buffer.byteLength(value));assert.equal(row.sha256,createHash('sha256').update(value).digest('hex'));
  }
  assert.ok(built.child.includes('await qualifyUploadDeleteMethods('));assert.equal(built.child.includes('qualifyUploadReadbackMethods'),false);
  for(const text of ['ApprovedP6PowerShellCandidate','ApprovedP6RetainedSourceIdentity','Require-ReviewSources','Confirm-P6ProviderProcessAbsent','RUN_STARTED',"'SOURCE'", "'SDK'",'120','30'])assert.ok(built.runner.includes(text),text);
  for(const row of built.added)assert.ok(built.runner.includes(row.sha256));
  for(const row of built.files){const actual=fs.readFileSync(new URL('../'+row.path,import.meta.url));assert.equal(actual.length,row.bytes);assert.equal(createHash('sha256').update(actual).digest('hex'),row.sha256);}
  assert.throws(()=>buildUploadDeleteSdkSource(()=>Buffer.from('changed')));
  assert.equal(fs.existsSync(built.root),false,'Future evidence root must not be created by source preparation');
});
