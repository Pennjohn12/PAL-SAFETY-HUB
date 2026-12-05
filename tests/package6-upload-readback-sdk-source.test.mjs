import test from 'node:test';
import assert from 'node:assert/strict';
import {buildUploadReadbackSdkSource} from '../tools/package6-upload-readback-sdk-source.mjs';
test('fresh readback proposal replaces old method cases only and retains strict one-run identity/load/network/process guards',()=>{
  const b=buildUploadReadbackSdkSource();assert.equal(b.executed,false);assert.equal(b.added.length,2);
  assert.match(b.runner,/ApprovedP6UploadReadbackSdkCheck/);assert.match(b.runner,/ApprovedP6PowerShellCandidate/);assert.match(b.runner,/ApprovedP6RetainedSourceIdentity/);
  assert.match(b.runner,/pal-p6-upload-readback-sdk-r01/);assert.match(b.child,/qualifyUploadReadbackMethods/);assert.doesNotMatch(b.child,/qualifyUploadOwnedMethods|qualifyUploadCopyClosureMethod/);
  assert.match(b.child,/guard.blocked\(\)!==0/);assert.match(b.child,/sourceGuard.postflight\(\)/);assert.match(b.child,/IDENTITY_EXCLUDED_LIMIT/);
  assert.match(b.child,/READBACK_CASES_2\|METADATA_REPLIES_4\|STREAM_REPLIES_2\|STREAM_BYTES_18/);
  for(const row of b.added){assert.ok(b.runner.includes(row.sha256));assert.ok(b.runner.includes(String(row.bytes)));}
  assert.throws(()=>buildUploadReadbackSdkSource(()=>Buffer.from('changed historical source')),/P6_READBACK_SOURCE_DENIED/);
});
