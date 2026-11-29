import test from 'node:test';
import assert from 'node:assert/strict';
import {buildUploadMethodsR03Source} from '../tools/package6-upload-methods-r03-source.mjs';
test('r03 preserves snapshot/source/alias guards and limits while binding new qualifier and diagnostic-only changes',()=>{
  const b=buildUploadMethodsR03Source();assert.equal(b.executed,false);assert.match(b.child,/f2244eb9cb7250f4a6b8811a4246dec663e0a8ef4c3dff712db393e3276d34dc/);
  assert.match(b.child,/GUARD_ATTEMPTS_/);assert.match(b.child,/networkGuard=installNativeSdkNetworkDeny/);assert.match(b.child,/MODULE_NOT_FOUND/);assert.match(b.child,/LOAD_CONTENT_DRIFT/);
  assert.match(b.proof,/120000,30000/);assert.match(b.runner,/METHOD_CASES_5/);assert.match(b.runner,/pal-p6-upload-methods-sdk-r03/);assert.ok(b.runner.includes(b.qualifier.sha256));
  assert.throws(()=>buildUploadMethodsR03Source(()=>Buffer.from('changed')));
});
test('only fixed method assertion identifiers can enter sanitized failure output',()=>{
  const child=buildUploadMethodsR03Source().child,a=child.indexOf('export function providerFailureOutput('),z=child.indexOf('\nif(process.argv[1]',a);assert.ok(a>=0&&z>a);
  const format=new Function(child.slice(a,z).replace('export function','function')+';return providerFailureOutput;')();
  for(const stage of ['CREATE','METADATA'])for(const assertion of ['INSTANCE','BIND','SAVE','RESULT','TAKE','OBSERVATION']){
    const message=`P6_UPLOAD_OWNED_METHOD_PRIMARY_${stage}|CLOSURE_PASS|ASSERTION_${assertion}`;
    assert.equal(format('QUALIFICATION',Error(message)),'P6_UPLOAD_METHODS_FAIL|QUALIFICATION|'+message);
  }
  for(const message of ['PRIVATE_PROVIDER_ERROR','P6_UPLOAD_OWNED_METHOD_PRIMARY_CREATE|CLOSURE_PASS|ASSERTION_PRIVATE','P6_UPLOAD_OWNED_METHOD_PRIMARY_CREATE|CLOSURE_PASS|ASSERTION_SAVE\nPRIVATE'])assert.equal(format('QUALIFICATION',Error(message)),'P6_UPLOAD_METHODS_FAIL|QUALIFICATION');
});
