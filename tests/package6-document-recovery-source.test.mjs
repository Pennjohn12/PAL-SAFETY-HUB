import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildDocumentRecoverySource} from '../tools/package6-document-recovery-source.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {buildUploadReceiptReaderSource} from '../tools/package6-upload-receipt-reader-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentJourneyFixture} from './helpers/package6-document-journey-fixture.mjs';
const bundle=buildDocumentRecoverySource(),sha=value=>createHash('sha256').update(value).digest('hex');
const denied=promise=>assert.rejects(promise,error=>error.code==='failed-precondition');
function journey(){
  const f=createDocumentJourneyFixture();
  // Reuse the existing fake services and actual current host, replacing only
  // the registered source bundle. No source/SDK/DB framework duplication.
  f.routes=loadDocumentHost(bundle)(f.options);return f;
}
async function committed(){
  const f=journey(),notes='Synthetic original note';
  const grant=await f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:9}});
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  const request={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken,expirationDate:'',notes}};
  await f.routes.finalizePublicIntakeUploadV2(request); // Deliberately discard reply.
  return {f,grant,request};
}
const state=f=>({counts:f.counts(),mutations:JSON.stringify(f.mutations),rows:JSON.stringify([...f.rows])});

test('same-version read-only route closes source graph and leaves qualified predecessor untouched',()=>{
  assert.equal(sha(JSON.stringify(buildDocumentInitiationSource())),bundle.manifest.priorNativeBundleSha256);
  assert.equal(bundle.manifest.files.length,45);assert.equal(bundle.manifest.routes.length,12);assert.equal(bundle.manifest.executionReady,false);
  assert.equal(bundle.manifest.routes.filter(name=>name==='confirmPublicIntakeUploadV2').length,1);
  for(const row of bundle.manifest.files)assert.equal(sha(bundle.files[row.path]),row.sha256);
  for(const row of bundle.manifest.receiptReader.files)assert.equal(sha(bundle.files[row.path]),row.sha256);
  assert.deepEqual(bundle.manifest.receiptReader.publicRecordProjection,['path','securityStatus','malwareScanStatus','downloadable']);
  assert.throws(()=>buildDocumentRecoverySource(()=>({...buildDocumentInitiationSource(),changed:true})),/SOURCE_DENIED/);
  assert.throws(()=>buildDocumentRecoverySource(undefined,()=>({...buildUploadReceiptReaderSource(),changed:true})),/SOURCE_DENIED/);
  const reader=bundle.files['functions-public-intake/public-upload-receipt-reader-candidate.js'];
  assert.doesNotMatch(reader,/runTransaction|createResumableUpload|getSignedUrl|queueInitialScan|\.delete\(/);
});

test('new callable preserves existing public-read limits and denies disabled request before body or backend',async()=>{
  const f=createDocumentServerFixture(),routes=loadDocumentHost(bundle)(f.options);
  const index=Object.keys(routes).indexOf('confirmPublicIntakeUploadV2'),registration=f.registered[index];
  assert.deepEqual(registration.config,{region:'us-central1',cors:true,timeoutSeconds:20,memory:'256MiB',maxInstances:20,serviceAccount:f.options.serviceAccount});
  let touched=0;await denied(routes.confirmPublicIntakeUploadV2({get data(){touched++;throw Error('PRIVATE');}}));
  assert.equal(touched,0);assert.equal(f.calls.length,0);assert.equal(f.mutations.length,0);
});

test('explicit callable confirms actual lost finalizer acknowledgement with no additional upload/write/scan/sign/delete',async()=>{
  const {f,request}=await committed(),before=state(f),readsBefore=f.calls.filter(x=>x[0]==='read').length;
  const result=await f.routes.confirmPublicIntakeUploadV2(request);
  assert.equal(result.replayed,true);assert.equal(result.status,'quarantined');assert.equal(result.scanQueueStatus,'check-current-status');
  assert.equal(result.record.downloadable,false);assert.equal(result.record.malwareScanStatus,'pending');
  assert.equal(f.calls.filter(x=>x[0]==='read').length-readsBefore,5);
  assert.doesNotMatch(JSON.stringify(result),/synthetic-capability|Synthetic original note|grantToken|https:|objectIdentity/);
  assert.deepEqual(state(f),before);
});

test('registered confirmation denies wrong original grant/context and post-read authority loss without reopening writes',async()=>{
  const {f,grant,request}=await committed();
  for(const delta of [{grantToken:'wrong'},{notes:'changed'},{authorizationId:'other'},{intakeId:'other'}]){
    const before=state(f);await denied(f.routes.confirmPublicIntakeUploadV2({data:{...request.data,...delta}}));assert.deepEqual(state(f),before);
  }
  const record=f.rows.get('publicIntakeUploadAuthorizations/'+grant.authorizationId);
  const originalState=record.state;record.state='issued';const held=state(f);
  await denied(f.routes.confirmPublicIntakeUploadV2(request));assert.deepEqual(state(f),held);record.state=originalState;
  let reads=0;f.afterRead(()=>{if(++reads===5)f.disable();});const before=state(f);
  await denied(f.routes.confirmPublicIntakeUploadV2(request));assert.equal(reads,5);assert.deepEqual(state(f),before);
});

test('both recovery routes project only public receipt fields even when stored receipt contains private extras',async()=>{
  const {f,grant,request}=await committed();
  const receipt=f.rows.get('publicIntakeUploadAuthorizations/'+grant.authorizationId).finalizationReceipt;
  const expected={path:receipt.record.path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false};
  Object.assign(receipt.record,{privateNote:'PRIVATE_STORED_NOTE',downloadUrl:'https://private.invalid/bearer',objectIdentity:{sha256:'PRIVATE_HASH'}});
  const before=state(f);
  for(const route of ['confirmPublicIntakeUploadV2','finalizePublicIntakeUploadV2']){
    const result=await f.routes[route](request);
    assert.deepEqual(result.record,expected);
    assert.doesNotMatch(JSON.stringify(result),/PRIVATE_|privateNote|downloadUrl|objectIdentity|https:/);
    assert.deepEqual(state(f),before);
  }
});
