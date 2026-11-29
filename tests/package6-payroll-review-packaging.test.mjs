import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildPayrollReviewCallableSource} from '../tools/package6-payroll-review-callable-source.mjs';
import {inspectLegacyRequires} from '../tools/package8-legacy-backend-source.mjs';
test('inactive payroll review package has an exact reachable local require closure and no SDK or unrelated source',()=>{
  const bundle=buildPayrollReviewCallableSource(),names=Object.keys(bundle.files);assert.ok(names.length>1);assert.ok(!names.includes('functions/index.js'));assert.ok(!names.includes('functions/p6-inactive-flow.js'));
  assert.deepEqual(bundle.manifest.routes,['getSensitivePayrollReviewV1']);assert.equal(bundle.manifest.files.length,names.length);
  for(const row of bundle.manifest.files){const source=bundle.files[row.path];assert.equal(Buffer.byteLength(source),row.bytes);assert.equal(createHash('sha256').update(source).digest('hex'),row.sha256);if(!row.path.endsWith('.json'))for(const spec of inspectLegacyRequires(source))assert.ok(spec.startsWith('.')||['crypto','node:crypto','node:util'].includes(spec));}
  assert.ok(!names.some(name=>/index\.js$/.test(name)));assert.equal(bundle.manifest.state,'INACTIVE_SOURCE_ONLY_NOT_SDK_OR_HTTP_QUALIFIED');
});
test('wrapper drift dynamic dependencies and nonbuffer reads refuse before qualification rather than adopting new source',()=>{
  const bytes=fs.readFileSync(new URL('../functions/sensitive-payroll-review-callable-candidate.js',import.meta.url));
  for(const read of [()=>Buffer.concat([bytes,Buffer.from('\nrequire(process.env.PRIVATE)')]),()=>Buffer.from('require("firebase-admin")'),()=>bytes.toString('utf8')])assert.throws(()=>buildPayrollReviewCallableSource(read),/PAYROLL_CALLABLE_SOURCE_DENIED/);
  assert.deepEqual(buildPayrollReviewCallableSource().manifest,buildPayrollReviewCallableSource().manifest);
});
