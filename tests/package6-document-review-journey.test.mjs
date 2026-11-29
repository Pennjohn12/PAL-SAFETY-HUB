import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
async function upload(f){const bytes=Buffer.from('%PDF-test'),grant=await f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:bytes.length}});
  await f.put(grant.uploadUrl,bytes,'application/pdf');await f.routes.finalizePublicIntakeUploadV2({data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});return grant;}
const data=path=>({intakeId:'intake-1',path,purpose:'Synthetic payroll identity review'});
test('same actual host journey quarantines scans audits independent approval then signs only the exact clean object',async()=>{
  const f=createDocumentReviewFixture(),grant=await upload(f);
  assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].downloadable,false);
  assert.deepEqual(await f.scan(grant.authorizationId),{code:200,body:{status:'clean'}});
  const record=f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0];assert.equal(record.malwareScanStatus,'clean');assert.equal(record.downloadable,false);
  const pending=await f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)});assert.equal(pending.status,'approval-required');assert.equal(f.reviewCounts().downloads,0);
  await assert.rejects(f.routes.approveSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{approvalId:pending.approvalId}}));
  assert.equal((await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}})).status,'approved');
  const result=await f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)});
  assert.equal(result.status,'authorized');assert.match(result.url,/^https:\/\/download\.example\.invalid\/modeled-generation-/);assert.equal(f.reviewCounts().downloads,1);
  assert.equal(f.rows.get('sensitiveDownloadApprovals/'+pending.approvalId).state,'consumed');
  const audits=[...f.rows].filter(([path])=>path.startsWith('sensitiveVaultAuditEvents/'));assert.ok(audits.some(([,r])=>r.action==='scan-result'));assert.ok(audits.some(([,r])=>r.action==='vault-download'&&r.decision==='allowed'));
  assert.equal(f.counts().deleteAttempts,0);assert.equal(Object.hasOwn(f.rows.get('newHireIntakes/intake-1'),'payrollIdFiles'),false);
});
test('ordinary employee revoked reviewer and unclean object cannot obtain a signed download',async()=>{
  const f=createDocumentReviewFixture(),grant=await upload(f);
  await assert.rejects(f.routes.getSensitiveIntakeVaultV1({auth:f.employeeAuth(),data:{intakeId:'intake-1',purpose:'Synthetic unauthorized check'}}));
  const pending=await f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)});
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  await assert.rejects(f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)}));assert.equal(f.reviewCounts().downloads,0);
  await f.scan(grant.authorizationId);f.users.get(f.identity.uid).disabled=true;
  await assert.rejects(f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)}));assert.equal(f.reviewCounts().downloads,0);
});
test('wrong scanner principal denies through actual private HTTP adapter without recording clean state',async()=>{
  const f=createDocumentReviewFixture(),grant=await upload(f);f.setIdentityMode('wrong-principal');const writes=f.mutations.length;
  assert.deepEqual(await f.scan(grant.authorizationId),{code:403,body:{error:'initial-scan-evidence-rejected'}});
  assert.equal(f.mutations.length,writes);assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].malwareScanStatus,'pending');assert.equal(f.reviewCounts().downloads,0);
});
test('an Admin cannot approve their own sensitive download and changed object generation cannot borrow another approval',async()=>{
  const f=createDocumentReviewFixture(),grant=await upload(f);await f.scan(grant.authorizationId);
  const own=await f.routes.requestSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:data(grant.path)});
  await assert.rejects(f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:own.approvalId}}),{code:'failed-precondition'});
  assert.equal(f.rows.get('sensitiveDownloadApprovals/'+own.approvalId).state,'pending');assert.equal(f.reviewCounts().downloads,0);
  const independent=await f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)});
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:independent.approvalId}});
  const original=f.storage.bucket.bind(f.storage);
  f.storage.bucket=name=>{const bucket=original(name);return {...bucket,file:(path,options)=>{
    const file=bucket.file(path,options);return {...file,async getMetadata(){const [metadata]=await file.getMetadata();return [{...metadata,generation:'999'}];}};
  }};};
  await assert.rejects(f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:data(grant.path)}),{code:'failed-precondition'});
  assert.equal(f.reviewCounts().downloads,0);assert.equal(f.rows.get('sensitiveDownloadApprovals/'+independent.approvalId).state,'approved');
});
