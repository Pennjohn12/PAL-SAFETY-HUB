import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildUploadProviderHostSource} from '../tools/package6-upload-provider-host-source.mjs';
const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url)),sha=value=>createHash('sha256').update(value).digest('hex');
test('saved upload child and scoped process proof match their reviewed in-memory derivation exactly',()=>{
  const prepared=buildUploadProviderHostSource();
  assert.equal(read('package6-upload-provider-check.mjs').toString(),prepared.childSource);
  assert.equal(read('package6-upload-provider-process-proof.ps1').toString(),prepared.proofSource);
  assert.equal(sha(read('package6-payroll-review-provider-check.mjs')),'1e18f2882e3a2276bd882d7cb56e5c6a6554e9a5b02870bf711bbf5d028b6032');
  assert.equal(sha(read('package6-review-provider-process-proof.ps1')),'99dce91d73bfca5ca2ee10ee2c4e47c0a8cc466a245094b2a4b364716c47c96c');
});
test('upload supervisor binds all literal local inputs and uses exact independent proof without executing helpers',()=>{
  const s=read('package6-upload-provider-sdk-run.ps1').toString();
  const pins=[...s.matchAll(/\(Join-Path \$repo '([^']+)'\)\s+(\d+)\s+'([a-f0-9]{64})'/g)];assert.ok(pins.length>=30);
  for(const [,name,length,hash]of pins){assert.ok(!name.includes('..'));const bytes=fs.readFileSync(new URL('../'+name.replaceAll('\\','/'),import.meta.url));
    assert.equal(bytes.length,Number(length),name);assert.equal(sha(bytes),hash,name);}
  for(const name of ['package6-upload-provider-check.mjs','package6-upload-provider-qualifier.mjs','package6-upload-provider-process-proof.ps1','package6-upload-provider-host-source.mjs',
    'package6-upload-scan-queue-source.mjs','package6-upload-receipt-candidate.mjs','package6-upload-recovery-closure.mjs'])assert.ok(pins.some(row=>row[1].endsWith(name)),name);
  assert.match(s,/Import-ReviewedDefinitions \(Join-Path \$repo 'tools\\package6-upload-provider-process-proof\.ps1'\)/);
  assert.match(s,/Invoke-P6ProviderProcessProof/);assert.match(s,/Require-ReviewSources;Require-ExactWorkspaceAcl \$retained;Require-ExactWorkspaceAcl \$root/);
});
test('upload scope keeps fresh-root one-attempt no-RPC caps and strict result counters distinct from payroll run',()=>{
  const s=read('package6-upload-provider-sdk-run.ps1').toString(),p=read('package6-upload-provider-process-proof.ps1').toString();
  assert.match(s,/param\(\[switch\]\$ApprovedP6UploadProviderSdkCheck/);
  assert.ok(s.indexOf('SPECIFIC_APPROVAL_REQUIRED')<s.indexOf('Import-ReviewedDefinitions'));
  assert.match(s,/Require-ExactWorkspaceAcl \$retained;Require-Absent \$root/);assert.match(s,/\[IO.FileMode\]::CreateNew/);assert.match(s,/RUN_STARTED/);
  assert.match(s,/pal-p6-upload-provider-sdk-r01/);assert.doesNotMatch(s,/pal-p6-review-provider-sdk-r04/);
  assert.match(s,/--approved-p6-upload-provider-sdk/);assert.match(s,/PAL_P6_PROVIDER_MODE'='NO_RPC'/);
  assert.match(s,/P6_UPLOAD_PROVIDER_PASS\\\|NATIVE_BINDINGS_2\\\|DISABLED_1\\\|MISSING_GRANT_1/);
  assert.match(s,/\[int\]\$Matches\[1\]\+\[int\]\$Matches\[2\]/);
  assert.match(p,/\$limit=if\(\$Phase -ceq 'SOURCE'\)\{120000\}else\{30000\}/);
  assert.match(p,/\$cap=if\(\$Phase -ceq 'SOURCE'\)\{1048576\}else\{65536\}/);
  assert.match(p,/\$Root -cne \$expectedRoot/);assert.match(p,/Confirm-P6ProviderProcessAbsent/);
  assert.doesNotMatch(s,/Remove-Item|Invoke-WebRequest|Invoke-RestMethod|npm install|pnpm install|gcloud/);
});
