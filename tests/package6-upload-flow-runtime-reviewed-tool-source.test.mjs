import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildUploadReviewedToolRunner} from '../tools/package6-upload-flow-runtime-reviewed-tool-source.mjs';
test('separate reviewed-tool proposal requires explicit two approvals and exact source hash before helper or root activity',()=>{
  const built=buildUploadReviewedToolRunner();assert.equal(built.manifest.toolAdopted,false);assert.equal(built.manifest.executed,false);
  assert.match(built.source,/-not \$ApprovedP6UploadMethodsSdkCheck -or -not \$ApprovedP6PowerShellCandidate/);
  assert.ok(built.source.indexOf("SDK_STOP|SOURCE_PIN")<built.source.indexOf("$stage='HELPERS'"));
  assert.equal((built.source.match(/Require-OwnedFile \$hostFile 301360/g)||[]).length,2);
  assert.match(built.source,/Invoke-P6ProviderProcessProof/);assert.match(built.source,/METHOD_CASES_5\\\|INTERCEPTED_REPLIES_4\\\|STREAM_BYTES_9/);
});
test('base runner drift denies proposal and untouched base still requires original tool',()=>{
  const old=fs.readFileSync(new URL('../tools/package6-upload-flow-runtime-methods-run.ps1',import.meta.url));
  assert.match(old.toString(),/362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139/);
  assert.throws(()=>buildUploadReviewedToolRunner(()=>Buffer.concat([old,Buffer.from('\n')])));
});
