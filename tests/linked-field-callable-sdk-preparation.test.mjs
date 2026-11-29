import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {qualifyDisabledCandidates} from '../tools/package8-linked-field-callable-sdk-check.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldCallableCandidate:createCandidate}=require('../functions/linked-field-callable-candidate');
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
function onCall(options,callback){
  const fn=()=>{};fn.run=callback;fn.__endpoint={platform:'gcfv2',region:[options.region],availableMemoryMb:256,
    timeoutSeconds:options.timeoutSeconds,minInstances:options.minInstances,maxInstances:options.maxInstances,concurrency:options.concurrency,
    cpu:options.cpu,serviceAccountEmail:options.serviceAccount,callableTrigger:{}};return fn;
}
test('SDK-check contract uses actual candidate callbacks but mocked native metadata/run and requires all caps and guards',async()=>{
  assert.deepEqual(await qualifyDisabledCandidates({createCandidate,onCall,HttpsError}),{routes:2,backendCalls:0,bodyReads:0});
  for(const [key,value] of Object.entries({platform:'gcfv1',region:['other'],availableMemoryMb:512,timeoutSeconds:31,
    minInstances:1,maxInstances:2,concurrency:2,cpu:2,serviceAccountEmail:'default',callableTrigger:{extra:true}})){
    const altered=(options,callback)=>{const fn=onCall(options,callback);fn.__endpoint[key]=value;return fn;};
    await assert.rejects(qualifyDisabledCandidates({createCandidate,onCall:altered,HttpsError}),/SDK_CHECK_DENIED/);
  }
});
test('SDK check and runner pin reviewed inputs and retain a closed thirty-second no-initialization boundary',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-linked-field-callable-sdk-check.mjs',import.meta.url),'utf8');
  const runner=fs.readFileSync(new URL('../tools/package8-linked-field-callable-sdk-run.ps1',import.meta.url),'utf8');
  for(const file of ['tools/package8-linked-field-callable-sdk-check.mjs','tools/package8-field-read-transaction-run.ps1',
    'tools/package8-current-source-registry-validation.ps1','tools/package8-sdk14-transaction-run.ps1',
    'PAL_CONTROL/PACKAGE_8_10_CALLABLE_CANDIDATE_SOURCE_MANIFEST.json']){
    const b=fs.readFileSync(new URL('../'+file,import.meta.url));assert.ok(runner.includes(createHash('sha256').update(b).digest('hex')),file);assert.ok(runner.includes(String(b.length)),file);
  }
  assert.match(runner,/'node' 30000 65536 \$environment/);assert.match(runner,/Require-Absent \$root/);
  assert.match(runner,/FileMode\]::CreateNew/);assert.match(runner,/SPECIFIC_APPROVAL_REQUIRED/);
  assert.match(source,/--approved-local-sdk-registration/);assert.match(source,/SDK \.run deliberately bypasses HTTP token verification/);
  assert.ok(source.indexOf('verifyInputs();')<source.indexOf("sdkRequire('firebase-functions/v2/https')"));
  assert.ok(source.lastIndexOf('verifyInputs();')>source.indexOf('await qualifyDisabledCandidates('));
  assert.doesNotMatch(source+runner,/initializeApp\(|getFirestore\(|getAuth\(|getUser\(|firebase\.exe|java\.exe|pnpm\.mjs|Remove-Item|fetch\(|https?:\/\//);
});
