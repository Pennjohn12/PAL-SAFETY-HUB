import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildPayrollReviewRuntimeSource} from '../tools/package6-payroll-review-runtime-source.mjs';
import {buildPayrollReviewCallableSource} from '../tools/package6-payroll-review-callable-source.mjs';
test('runtime source manifest adds only its pinned local composition and retains exact original callable source',()=>{
  const old=buildPayrollReviewCallableSource(),bundle=buildPayrollReviewRuntimeSource();
  assert.deepEqual(bundle.manifest.routes,['getSensitivePayrollReviewV1']);assert.equal(Object.keys(bundle.files).length,Object.keys(old.files).length+1);
  for(const [name,source]of Object.entries(old.files))assert.equal(bundle.files[name],source);
  for(const row of bundle.manifest.files)assert.equal(createHash('sha256').update(bundle.files[row.path]).digest('hex'),row.sha256);
  assert.equal(bundle.manifest.state,'INACTIVE_RUNTIME_SOURCE_ONLY_NOT_NATIVE_QUALIFIED');
});
test('runtime entry drift nonbuffer and dynamic or external code do not enter the pinned source closure',()=>{
  const bytes=fs.readFileSync(new URL('../functions/sensitive-payroll-review-runtime-candidate.js',import.meta.url));
  for(const value of [bytes.toString(),Buffer.concat([bytes,Buffer.from('\nrequire(process.env.ANY)')]),Buffer.from('require("firebase-admin")')])assert.throws(()=>buildPayrollReviewRuntimeSource(()=>value),/PAYROLL_RUNTIME_SOURCE_DENIED/);
});
