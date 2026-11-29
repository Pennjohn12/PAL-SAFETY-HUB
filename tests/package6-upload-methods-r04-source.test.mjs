import test from 'node:test';
import assert from 'node:assert/strict';
import {buildUploadMethodsR04Source} from '../tools/package6-upload-methods-r04-source.mjs';
test('new identity contract requires a separate approval flag before helpers and retains all native safety limits',()=>{
  const b=buildUploadMethodsR04Source();assert.equal(b.executed,false);assert.match(b.runner,/-not \$ApprovedP6RetainedSourceIdentity/);
  assert.ok(b.runner.indexOf('-not $ApprovedP6RetainedSourceIdentity')<b.runner.indexOf("$stage='HELPERS'"));
  assert.equal((b.runner.match(/Require-OwnedFile \(Join-Path \$repo/g)||[]).length,51);
  assert.match(b.child,/verifyRetainedSourceIdentity\(retained\)/);assert.match(b.child,/retainedIdentitySha256:identity.identitySha256/);
  assert.match(b.child,/MODULE_NOT_FOUND/);assert.match(b.child,/LOAD_CONTENT_DRIFT/);assert.match(b.child,/sourceGuard.postflight\(\)/);
  assert.match(b.child,/if\(guard.blocked\(\)!==0\)deny\(\)/);assert.match(b.proof,/120000,30000/);assert.match(b.runner,/METHOD_CASES_5/);
  assert.throws(()=>buildUploadMethodsR04Source(()=>Buffer.from('changed')));
});
test('new identity diagnostics expose only curated reason codes, never private exceptions or getters',()=>{
  const s=buildUploadMethodsR04Source().child,a=s.indexOf('export function providerFailureOutput('),z=s.indexOf('\nif(process.argv[1]',a);
  const format=new Function(s.slice(a,z).replace('export function','function')+';return providerFailureOutput;')();
  for(const code of ['IDENTITY_SHAPE','IDENTITY_INTEGRITY','IDENTITY_PIN','IDENTITY_EXCLUDED_LIMIT'])assert.equal(format('SOURCE',Object.assign(Error('PRIVATE'),{code})),'P6_UPLOAD_METHODS_FAIL|SOURCE|'+code);
  assert.equal(format('SOURCE',Object.assign(Error('PRIVATE'),{code:'IDENTITY_PRIVATE'})),'P6_UPLOAD_METHODS_FAIL|SOURCE');
  let touched=0;const error={};Object.defineProperty(error,'code',{get(){touched++;return 'IDENTITY_PIN';}});assert.equal(format('SOURCE',error),'P6_UPLOAD_METHODS_FAIL|SOURCE');assert.equal(touched,0);
});
