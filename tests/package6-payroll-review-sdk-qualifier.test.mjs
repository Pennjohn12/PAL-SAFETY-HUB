import test from 'node:test';
import assert from 'node:assert/strict';
import {buildPayrollReviewCallableSource} from '../tools/package6-payroll-review-callable-source.mjs';
import {qualifyPayrollReviewCallable} from '../tools/package6-payroll-review-sdk-qualifier.mjs';
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
function fakeSdk(mutate=()=>{}){return {HttpsError,onCall:(caps,handler)=>{const fn=()=>{throw Error('HTTP MUST NOT RUN');};fn.run=handler;fn.__endpoint={platform:'gcfv2',region:[caps.region],timeoutSeconds:caps.timeoutSeconds,availableMemoryMb:256,minInstances:caps.minInstances,maxInstances:caps.maxInstances,concurrency:caps.concurrency,cpu:caps.cpu,serviceAccountEmail:caps.serviceAccount,callableTrigger:{}};mutate(fn.__endpoint);return fn;}};}
test('disabled payroll-review qualification profile exercises exact local closure with fake SDK and no request data or backend touches',async()=>{
  assert.deepEqual(await qualifyPayrollReviewCallable({bundle:buildPayrollReviewCallableSource(),https:fakeSdk()}),{routes:1,bodyOrBackendTouches:0});
});
test('qualification refuses changed source and endpoint drift instead of treating self-consistency as acceptance',async()=>{
  const bundle=structuredClone(buildPayrollReviewCallableSource());bundle.files[bundle.manifest.entry]+='\nthrow Error("PRIVATE");';
  await assert.rejects(qualifyPayrollReviewCallable({bundle,https:fakeSdk()}),/P6_REVIEW_SDK_QUALIFICATION_DENIED/);
  for(const mutate of [e=>e.maxInstances=2,e=>e.serviceAccountEmail='wrong',e=>e.callableTrigger={unsafe:true},e=>e.secretEnvironmentVariables=[{key:'PRIVATE'}]])await assert.rejects(qualifyPayrollReviewCallable({bundle:buildPayrollReviewCallableSource(),https:fakeSdk(mutate)}),/P6_REVIEW_SDK_QUALIFICATION_DENIED/);
});
