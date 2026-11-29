import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadProviderHostSource} from '../tools/package6-upload-provider-host-source.mjs';
import {buildUploadScanQueueSource} from '../tools/package6-upload-scan-queue-source.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('upload child is parsed UNLINKED with fresh scope and exact generated upload source binding',()=>{
  const b=buildUploadProviderHostSource();assert.equal(b.manifest.executionReady,false);
  assert.equal(b.manifest.bundleSha256,sha(JSON.stringify(buildUploadScanQueueSource())));
  assert.equal(b.manifest.childSha256,sha(b.childSource));assert.equal(b.manifest.proofSha256,sha(b.proofSource));
  const module=new vm.SourceTextModule(b.childSource);assert.equal(module.status,'unlinked');
  assert.ok(module.dependencySpecifiers.every(spec=>spec.startsWith('node:')||spec.startsWith('file:')));
  assert.match(b.childSource,/--approved-p6-upload-provider-sdk/);assert.match(b.childSource,/pal-p6-upload-provider-sdk-r01/);
  assert.doesNotMatch(b.childSource,/pal-p6-review-provider-sdk-r04|firebase-admin\/auth|qualifyPayrollReviewNativeProviders/);
  assert.match(b.childSource,/if\(sha\(JSON\.stringify\(bundle\)\)!=='[a-f0-9]{64}'\)deny\(\)/);
  assert.match(b.childSource,/if\(sha\(JSON\.stringify\(buildUploadScanQueueSource\(\)\)\)!=='[a-f0-9]{64}'\)deny\(\)/);
});
test('prepared upload host preserves guard-before-SDK order caps and both exact negative lookup boundaries',()=>{
  const {childSource:s,proofSource:p}=buildUploadProviderHostSource();
  const guard=s.indexOf('installNativeSdkNetworkDeny(slots)'),covered=s.indexOf('sourceGuard=createProviderCoveredLoadGuard'),load=s.indexOf("stage='SDK'"),key=s.indexOf("stage='SYNTHETIC_CERT'");
  assert.ok(guard>0&&covered>guard&&load>covered&&key>load);
  assert.ok(s.indexOf("Object.defineProperty(Module,'_resolveFilename'")<load);
  assert.match(s,/guard\.blocked\(\)!==0/);assert.match(s,/sourceGuard\.postflight\(\)/);
  assert.match(s,/approvedAbsences>=16/);assert.match(s,/request:'supports-color'/);assert.match(s,/request:'\.\.\/\.\.\/package\.json'/);
  assert.match(s,/P6_UPLOAD_PROVIDER_PRIMARY_\(SOURCE\|APP\|PROVIDERS\|REGISTRATION\|DISABLED\|MISSING_GRANT\|NONE\)/);
  assert.match(p,/pal-p6-upload-provider-sdk-r01/);assert.doesNotMatch(p,/pal-p6-review-provider-sdk-r04/);
  assert.match(p,/\$limit=if\(\$Phase -ceq 'SOURCE'\)\{120000\}else\{30000\}/);
  assert.match(p,/Confirm-P6ProviderProcessAbsent/);assert.match(p,/-OperationTimeoutSec 5/);
});
test('reused bootstrap or proof drift is rejected before a host candidate is produced',()=>{
  for(const name of ['package6-payroll-review-provider-check.mjs','package6-review-provider-process-proof.ps1']){
    const reader=file=>{const data=fs.readFileSync(new URL('../tools/'+file,import.meta.url));return file===name?Buffer.concat([data,Buffer.from('\n/*drift*/')]):data;};
    assert.throws(()=>buildUploadProviderHostSource(reader),/^Error: P6_UPLOAD_HOST_SOURCE_DENIED$/);
  }
});
