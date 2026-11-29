// New matrix derivation only. Executes actual host policy with memory ports.
// No native request provenance, ownership, cleanup or real-service acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
import {checkDocumentFlowStageMatrix, documentFlowBoundedManifest, DOCUMENT_FLOW_STAGE_MATRIX} from '../tools/package6-document-flow-runtime-matrix.mjs';
import {prepareDocumentFlowRuntimePlan, DOCUMENT_HOST_BUNDLE, documentFlowHash} from '../tools/package6-document-flow-runtime-plan.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
test('derive exact finite mutation matrix for the current canonical document journey', async () => {
  assert.equal(documentFlowHash(JSON.stringify(buildDocumentInitiationSource())), DOCUMENT_HOST_BUNDLE);
  const f = createDocumentReviewFixture(), stages = [], transactions = [];
  const runTransaction = f.db.runTransaction.bind(f.db);
  f.db.runTransaction = async callback => {
    let writes = 0; const result = await runTransaction(async tx => {
      const capture = {get: tx.get};
      for (const name of ['create', 'set', 'update']) capture[name] = (...args) => {writes++; return tx[name](...args);};
      return callback(capture);
    }); transactions.push(writes); return result;
  };
  const stage = async (name, action) => {
    const offset = f.mutations.length, before = new Set(f.rows.keys()), t = transactions.length, objects = f.objectEntries().length;
    const result = await action(), mutations = f.mutations.slice(offset), groups = {};
    for (const mutation of mutations) {const collection = mutation.path.split('/')[0]; groups[collection] = (groups[collection] || 0) + 1;}
    stages.push({name, writes: mutations.length, createdPaths: [...f.rows.keys()].filter(path => !before.has(path)).length,
      collections: groups, transactionWrites: transactions.slice(t), objectDelta: f.objectEntries().length - objects}); return result;
  };
  const purpose = 'Synthetic payroll identity review', bytes = Buffer.from('%PDF-test');
  const grant = await stage('ISSUE', () => f.routes.createPublicIntakeUploadV2({data: {...f.request.data,
    folder: 'payrollIdUploads', name: 'synthetic.pdf', type: 'Social Security Card', contentType: 'application/pdf', size: bytes.length}}));
  await stage('PUT', () => f.put(grant.uploadUrl, bytes, 'application/pdf'));
  const finalize = {data: {...f.request.data, authorizationId: grant.authorizationId, grantToken: grant.grantToken}};
  await stage('FINALIZE', () => f.routes.finalizePublicIntakeUploadV2(finalize));
  const receipt = await stage('FINALIZE_REPLAY', () => f.routes.finalizePublicIntakeUploadV2(finalize)); assert.equal(receipt.replayed, true);
  const status = () => f.routes.getSensitiveIntakeVaultV1({auth: f.reviewerAuth(), data: {intakeId: 'intake-1', purpose}});
  const request = () => f.routes.requestSensitiveIntakeDownloadV1({auth: f.reviewerAuth(), data: {intakeId: 'intake-1', path: grant.path, purpose}});
  const queue = () => f.routes.listSensitiveVaultApprovalsV1({auth: f.adminAuth(), data: {purpose}});
  await stage('STATUS_HELD', status); await stage('SCAN', () => f.scan(grant.authorizationId)); await stage('STATUS_CLEAN', status);
  const pending = await stage('REQUEST_APPROVAL', request); assert.equal(pending.status, 'approval-required');
  await stage('ADMIN_QUEUE', queue);
  await stage('APPROVE', () => f.routes.approveSensitiveIntakeDownloadV1({auth: f.adminAuth(), data: {approvalId: pending.approvalId}}));
  await stage('ADMIN_QUEUE_REFRESH', queue); await stage('REQUESTER_STATUS_REFRESH', status);
  assert.equal((await stage('DOWNLOAD', request)).status, 'authorized');
  assert.ok(transactions.length > 0); assert.equal(f.counts().deleteAttempts, 0);
  assert.equal(stages.find(row => row.name === 'FINALIZE_REPLAY').writes, 0);
  const paths = new Set(f.mutations.map(row => row.path)), collections = {};
  for (const path of paths) {const key = path.split('/')[0]; collections[key] = (collections[key] || 0) + 1;}
  const checked = checkDocumentFlowStageMatrix(stages.map(({createdPaths, ...row}) => row));
  assert.equal(checked.applicationWrites, f.mutations.length); assert.equal(checked.uniqueApplicationDocumentPaths, paths.size);
  assert.deepEqual(collections, {publicIntakeUploadAuthorizations: 1, newHireIntakes: 1, sensitiveIntakeVaults: 1,
    sensitiveVaultAuditEvents: 8, sensitiveVaultAuditState: 1, sensitiveDownloadApprovals: 1});
  assert.equal(checked.maxTransactionWrites, Math.max(...transactions)); assert.equal(checked.objectPaths, f.objectEntries().length);
  assert.equal(f.counts().metadataUpdates, 1); assert.equal(f.reviewCounts().downloads, 1); assert.equal(f.reviewCounts().approvals, 1);
  assert.equal(checked.actorSetupIncluded, false); assert.equal(checked.executionReady, false);
});
test('full matrix is distinct from old bounds and binds exactly thirteen paths, with no deletion capability', () => {
  const plan = prepareDocumentFlowRuntimePlan({owner: 'p6document-' + 'c'.repeat(32), sourceBucket: 'synthetic-left-bucket', scanBucket: 'synthetic-right-bucket'});
  const input = {authorizationId: 'generated-grant-1', approvalId: 'generated-approval-1', officeUid: 'synthetic-office', adminUid: 'synthetic-admin',
    auditIds: Array.from({length: 8}, (_, i) => '00000000-0000-4000-8000-' + String(i).padStart(12, '0'))};
  const manifest = documentFlowBoundedManifest(plan, input); assert.equal(manifest.documents.length, 13); assert.equal(manifest.objects.length, 2);
  assert.equal(manifest.documents.some(path => path.startsWith('users/')), false); assert.equal(manifest.readOnlyProfileDependencies.length, 2);
  assert.equal(manifest.cleanupReady, false); assert.equal(manifest.ownershipCredit, false); assert.equal(typeof manifest.remove, 'undefined');
  assert.equal(manifest.prerequisites.denialPathsCovered, false); assert.equal(manifest.prerequisites.setupWritesCovered, false);
  assert.ok(manifest.prerequisites.globallyEmptyBeforeSetup.includes('sensitiveFalsePositiveReviews'));
  assert.match(manifest.prerequisites.headRestriction, /MUST_NOT/);
  assert.throws(() => documentFlowBoundedManifest(plan, {...input, auditIds: [...input.auditIds, input.auditIds[0]]}));
  assert.throws(() => documentFlowBoundedManifest(plan, {...input, adminUid: input.officeUid}));
  assert.throws(() => documentFlowBoundedManifest(plan, {...input, approvalId: '../other'}));
  const altered = DOCUMENT_FLOW_STAGE_MATRIX.map(row => ({...row})); altered[3] = {...altered[3], writes: 1};
  assert.throws(() => checkDocumentFlowStageMatrix(altered), 'replay cannot gain ownership by widening counts');
  let called = false; const bad = [...input.auditIds]; Object.defineProperty(bad, '0', {enumerable: true, get() {called = true; return input.auditIds[0];}});
  assert.throws(() => documentFlowBoundedManifest(plan, {...input, auditIds: bad})); assert.equal(called, false);
});
