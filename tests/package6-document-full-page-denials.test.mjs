// Same saved page and current 47-file host. All identity, storage and browser ports
// are modeled; these are combined local denials, not native/cloud acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createFullPageFixture} from './helpers/package6-document-full-page-fixture.mjs';

async function clean() {
  const x = createFullPageFixture();
  await assert.rejects(x.upload.run());
  const receipt = await x.upload.c.window.recoverSensitiveUpload();
  assert.ok(receipt);
  const grant = [...x.server.rows].find(([path]) => path.startsWith('publicIntakeUploadAuthorizations/'));
  assert.deepEqual(await x.scan(grant[0].split('/')[1]), {code:200, body:{status:'clean'}});
  assert.equal((await x.office.status()).counts.clean, 1);
  return {...x, path:receipt.record.path};
}
const downloadCalls = x => x.office.calls.filter(call => call.route === 'requestSensitiveIntakeDownloadV1');
const denied = promise => assert.rejects(promise, error => error.code === 'permission-denied' && !/https:\/\//.test(error.message));
function noRelease(x) {
  assert.equal(x.server.reviewCounts().downloads, 0);
  assert.equal(x.server.commits.length, 0);
  assert.equal(x.office.opened.length, 0);
  assert.equal(x.admin.opened.length, 0);
  assert.equal(x.server.counts().deleteAttempts, 0);
}

test('same-host Office candidate cannot list or approve its own pending request', async () => {
  const x = await clean();
  await x.office.request(x.path);
  const approvalId = downloadCalls(x).at(-1).result.approvalId;
  const before = x.office.calls.length;
  assert.equal(await x.office.queue(), undefined);
  assert.equal(await x.office.approve(approvalId), undefined);
  assert.equal(x.office.calls.length, before, 'page must not dispatch the Admin-only actions');
  await denied(x.server.routes.approveSensitiveIntakeDownloadV1({auth:x.server.reviewerAuth(), data:{approvalId}}));
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/' + approvalId).state, 'pending');
  noRelease(x);
});

test('same-host Admin requester cannot approve itself through the actual route', async () => {
  const x = await clean();
  assert.equal((await x.admin.status()).counts.clean, 1);
  assert.equal((await x.admin.request(x.path)).phase, 'approval-required');
  const approvalId = x.admin.calls.find(call => call.route === 'requestSensitiveIntakeDownloadV1').result.approvalId;
  await assert.rejects(x.server.routes.approveSensitiveIntakeDownloadV1({auth:x.server.adminAuth(), data:{approvalId}}), {code:'failed-precondition', message:'This approval request cannot be approved.'});
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/' + approvalId).state, 'pending');
  noRelease(x);
});

for (const revoke of ['disabled-user','removed-entitlement']) test('loaded clean page cannot download after ' + revoke, async () => {
  const x = await clean();
  await x.office.request(x.path);
  const approvalId = downloadCalls(x).at(-1).result.approvalId;
  await x.admin.queue();
  assert.equal((await x.admin.approve(approvalId)).phase, 'approved');
  assert.equal((await x.office.status()).counts.clean, 1);
  if (revoke === 'disabled-user') x.server.users.get(x.server.identity.uid).disabled = true;
  else x.server.rows.get('users/' + x.server.identity.uid).sensitiveVaultAccess = false;
  const result = await x.office.request(x.path);
  assert.equal(result, undefined);
  assert.match(x.office.nodes.get('sensitive-document-journey-status').textContent, /not confirmed/);
  assert.equal(downloadCalls(x).at(-1).error.code, 'permission-denied');
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/' + approvalId).state, 'approved');
  noRelease(x);
  await x.office.status();
  assert.doesNotMatch(x.office.target.innerHTML, /Request Protected Download/);
  const before = downloadCalls(x).length;
  await x.office.request(x.path);
  assert.equal(downloadCalls(x).length, before, 'failed refresh must not preserve usable stale selection');
});

test('loaded clean page cannot use an approved download after the server relocks the file', async () => {
  const x = await clean();
  await x.office.request(x.path);
  const approvalId = downloadCalls(x).at(-1).result.approvalId;
  await x.admin.queue(); await x.admin.approve(approvalId); await x.office.status();
  const vaultPath = 'sensitiveIntakeVaults/' + x.server.intakeId;
  x.server.rows.get(vaultPath).payrollIdFiles[0].malwareScanStatus = 'infected';
  x.server.bump(vaultPath);
  assert.equal(await x.office.request(x.path), undefined);
  assert.match(x.office.nodes.get('sensitive-document-journey-status').textContent, /not confirmed/);
  assert.equal(downloadCalls(x).at(-1).error.code, 'failed-precondition');
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/' + approvalId).state, 'approved');
  noRelease(x);
  assert.equal((await x.office.status()).counts.locked, 1);
  const before = downloadCalls(x).length;
  await x.office.request(x.path);
  assert.equal(downloadCalls(x).length, before);
});
