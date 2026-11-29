import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentJourneyFixture} from './helpers/package6-document-journey-fixture.mjs';
async function upload(f){
  const bytes=Buffer.from('%PDF-test');
  const grant=await f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:bytes.length}});
  await f.put(grant.uploadUrl,bytes,grant.contentType);
  const request={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken,expirationDate:'',notes:'Synthetic private note'}};
  return {grant,request,result:await f.routes.finalizePublicIntakeUploadV2(request)};
}
test('actual issued grant traverses modeled PUT and actual hash/quarantine/queue/finalizer without public private fields',async()=>{
  const f=createDocumentJourneyFixture(),{grant,result}=await upload(f);
  assert.equal(result.status,'quarantined');assert.equal(result.record.path,grant.path);assert.equal(result.record.securityStatus,'quarantined');
  assert.equal(result.record.malwareScanStatus,'pending');assert.equal(result.record.downloadable,false);assert.equal(result.totalCount,1);
  assert.equal(f.rows.get('publicIntakeUploadAuthorizations/'+grant.authorizationId).state,'scan-queued');
  const count=f.counts();assert.equal(count.uploadSessions,1);assert.equal(count.puts,1);assert.equal(count.copies,1);assert.equal(count.recordedUploads,1);assert.equal(count.deleteAttempts,0);assert.equal(count.signedDownloads,0);
  assert.equal(f.objectEntries().length,2);assert.equal(Object.hasOwn(f.rows.get('newHireIntakes/intake-1'),'payrollIdFiles'),false);
  const view=await f.routes.getPublicIntakeV2(f.request);assert.equal(view.intake.payrollIdUploadCount,1);assert.equal(Object.hasOwn(view.intake,'payrollIdFiles'),false);
  assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdNotes,'Synthetic private note');
});
test('lost first finalizer acknowledgement is recovered by actual canonical receipt with no grant PUT copy or record duplication',async()=>{
  const f=createDocumentJourneyFixture(),{request,result}=await upload(f),before=f.counts();
  // The first result is intentionally not delivered to a browser caller.
  const confirmed=await f.routes.finalizePublicIntakeUploadV2(request);
  assert.equal(confirmed.status,result.status);assert.equal(confirmed.totalCount,result.totalCount);
  assert.deepEqual(confirmed,{status:'quarantined',scanQueueStatus:'check-current-status',replayed:true,totalCount:1,
    record:{path:result.record.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}});
  assert.deepEqual(f.counts(),before);
  assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles.length,1);
});
