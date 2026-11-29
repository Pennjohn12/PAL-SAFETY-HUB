import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyPayrollReviewSdkInputs} from '../tools/package6-payroll-review-sdk-check.mjs';
test('next review SDK inputs are verified by source and retained metadata only without evaluating external SDK modules',()=>{
  const bundle=verifyPayrollReviewSdkInputs();assert.deepEqual(bundle.manifest.routes,['getSensitivePayrollReviewV1']);assert.equal(bundle.manifest.state,'INACTIVE_SOURCE_ONLY_NOT_SDK_OR_HTTP_QUALIFIED');assert.ok(bundle.manifest.files.length>1);
});
test('review SDK runner pins exact source and reuses bounded secure-workspace and owned-process helpers with fresh attempt marker',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-payroll-review-sdk-run.ps1',import.meta.url),'utf8'),pins=[...source.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) (\d+) '([a-f0-9]{64})'/g)];assert.equal(pins.length,11);
  for(const pin of pins){const bytes=fs.readFileSync(new URL('../'+pin[1].replaceAll('\\','/'),import.meta.url));assert.equal(bytes.length,Number(pin[2]));assert.equal(createHash('sha256').update(bytes).digest('hex'),pin[3]);}
  for(const text of ['SPECIFIC_APPROVAL_REQUIRED','CONTROL_ROOM','Require-Absent $root','Initialize-SecureWorkspace $root',"'RUN_STARTED'",'[IO.FileMode]::CreateNew','$attempt.Flush($true)','10000 1048576','30000 65536','PROCESS_DESCENDANT_REMAINS','Require-ExactWorkspaceAcl $retained'])assert.ok(source.includes(text),text);
  assert.ok(!/Remove-Item|Copy-Item|pnpm|npm install|java\.exe/.test(source));assert.ok(source.includes('pal-p6-review-callable-sdk-r01'));
});
test('review native check requires exact approval environment and installs process network guards before the first SDK evaluation',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-payroll-review-sdk-check.mjs',import.meta.url),'utf8');
  for(const slot of ['node:net','node:tls','node:http','node:https','node:http2','node:dgram','node:dns','node:child_process','node:worker_threads','fetch'])assert.ok(source.includes(slot));
  assert.ok(source.indexOf('const guard=installNativeSdkNetworkDeny')<source.indexOf("apps=load('firebase-admin/app')"));assert.ok(source.includes('apps.getApps().length!==0'));assert.ok(source.includes('guard.blocked()!==0'));assert.ok(!source.includes('initializeApp('));
  for(const denied of ['GOOGLE_APPLICATION_CREDENTIALS','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','NODE_OPTIONS','HTTP_PROXY'])assert.ok(source.includes(denied));
  assert.ok(source.includes('--approved-p6-review-sdk'));assert.ok(source.includes('demo-pal-p6-review-sdk'));
});
