import test from 'node:test';
import assert from 'node:assert/strict';
import {sensitiveDocumentJourneyAppFixture as fixture, appJourneyReturnSource} from './helpers/sensitive-document-journey-app-fixture.mjs';
const latest = f => f.updates.at(-1);
async function clean(f) {await f.upload(); f.scan('clean'); await f.status();}

test('current app upload, held/scan status, independent approval and audited download form one explicit journey', async () => {
  const f = fixture(); assert.equal(f.uploadCalls.length, 0); assert.equal(f.calls.length, 0); assert.equal(f.updates.length, 0);
  assert.equal(f.scope.uploadStorageAndScanSynthetic, true);
  assert.equal(typeof appJourneyReturnSource().contractOverlay, 'boolean');
  const receipt = await f.upload(); assert.equal(receipt.status, 'quarantined'); assert.equal(latest(f).phase, 'held');
  assert.deepEqual(f.uploadCalls.map(x => x.stage), ['grant', 'put', 'finalize']); assert.equal(f.calls.length, 0);
  await f.status(); assert.equal(latest(f).counts.held, 1); await f.request(); assert.equal(f.signed.length, 0);
  f.scan('scanning'); await f.status(); assert.equal(latest(f).counts.scanning, 1); await f.request(); assert.equal(f.signed.length, 0);
  f.scan('clean'); await f.status(); assert.equal(latest(f).counts.clean, 1);
  await f.request(); assert.equal(latest(f).phase, 'approval-required'); assert.equal(f.opened.length, 0);
  const pending = f.approvals()[0]; assert.equal(pending.state, 'pending');
  f.account('admin-1'); await f.queue(); await f.approve(pending.id);
  assert.equal(latest(f).phase, 'approved'); assert.equal(f.approvals()[0].state, 'approved'); assert.equal(f.opened.length, 0);
  f.account('reviewer-1'); await f.request(); assert.equal(f.opened.length, 0, 'fresh status is required after account switch');
  await f.status(); await f.request(); assert.equal(latest(f).phase, 'open-requested'); assert.equal(f.opened.length, 1);
  assert.equal(f.approvals()[0].state, 'consumed'); assert.equal(f.signed[0].options.queryParams.generation, '123'); f.assertAuditChain();
  const audit = f.events.findLastIndex(row => row.kind === 'commit' && row.path.startsWith('sensitiveVaultAuditEvents/'));
  assert.ok(audit >= 0 && audit < f.events.findIndex(row => row.kind === 'open'));
  assert.doesNotMatch(JSON.stringify(f.updates), /synthetic-public-capability|grant-secret|https:|PRIVATE|Synthetic identity verification/);
});

test('public capability cannot become reviewer authority or a client clean/download receipt', async () => {
  const f = fixture(); f.browser.currentUser = null; f.browser.auth.currentUser = null;
  await f.upload(); await f.status(); await f.request(); assert.equal(f.calls.length, 0); assert.equal(f.opened.length, 0);
  const forged = fixture(); forged.ports.upload = async () => ({status: 'quarantined', record: {path: 'x', securityStatus: 'quarantined', malwareScanStatus: 'clean', downloadable: true}, totalCount: 1});
  await assert.rejects(forged.upload(), /not confirmed/); assert.equal(latest(forged).phase, 'unconfirmed'); assert.equal(forged.calls.length, 0);
});

test('interrupted or unacknowledged upload preserves held state without a clean claim or automatic resend', async () => {
  const f = fixture(), hold = f.holdUpload(), uploading = f.upload(); await hold.ready;
  f.revokePublic(); hold.release(); await assert.rejects(uploading, /session changed/);
  assert.deepEqual(f.uploadCalls.map(x => x.stage), ['grant', 'put']); assert.notEqual(latest(f).phase, 'held');
  const lost = fixture(); lost.loseUploadAcknowledgement(); await assert.rejects(lost.upload());
  assert.equal(latest(lost).phase, 'unconfirmed'); assert.equal(lost.uploadCalls.filter(x => x.stage === 'finalize').length, 1);
  assert.equal(lost.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].malwareScanStatus, 'pending');
  await lost.status(); assert.equal(latest(lost).counts.held, 1); assert.equal(lost.opened.length, 0);
});

test('repeated in-flight upload and approval clicks cannot dispatch a second mutation', async () => {
  const f = fixture(), hold = f.holdUpload(), uploading = f.upload(); await hold.ready;
  await assert.rejects(f.upload(), /already being uploaded/); hold.release(); await uploading;
  assert.equal(f.uploadCalls.filter(x => x.stage === 'grant').length, 1); assert.equal(f.uploadCalls.filter(x => x.stage === 'finalize').length, 1);
  const approval = f.seedApproval({state: 'pending'}); f.account('admin-1'); await f.queue();
  const held = f.holdReply('approve-download'), first = f.approve(approval); await held.ready;
  await f.approve(approval); held.release(); await first;
  assert.equal(f.calls.filter(x => x.route === 'approve-download').length, 1); assert.equal(f.opened.length, 0);
});

test('switching to status and back cannot bypass an in-flight download mutation guard', async () => {
  const f = fixture(); await clean(f);
  const held = f.holdReply('download'), first = f.request(); await held.ready;
  await f.status(); await f.request();
  assert.equal(f.calls.filter(row => row.route === 'download').length, 1);
  held.release(); await first; assert.equal(f.opened.length, 0);
});

test('automatic queue refreshes keep their rendered approval buttons connected without additional reads', async () => {
  const f = fixture(); await clean(f); const first = f.seedApproval({requesterUid: 'reviewer-1', state: 'pending'});
  const second = f.seedApproval({requesterUid: 'reviewer-1', state: 'pending'});
  f.account('admin-1'); await f.status(); await f.request(); // Existing helper loads queue for this Admin.
  assert.match(f.target.innerHTML, new RegExp(first));
  await f.approve(first); assert.equal(f.approvals().find(row => row.id === first).state, 'approved');
  assert.match(f.target.innerHTML, new RegExp(second));
  await f.approve(second); assert.equal(f.approvals().find(row => row.id === second).state, 'approved');
  assert.equal(f.calls.filter(row => row.route === 'queue').length, 3, 'only the existing three automatic reads');
  assert.equal(f.calls.filter(row => row.route === 'approve-download').length, 2); assert.equal(f.opened.length, 0);
});

test('account/intake changes, signout and dismissal discard delayed download replies and journey messages', async () => {
  for (const change of [f => f.account('admin-1'), f => f.intake('intake-2'), f => f.close(), f => {
    f.browser.currentUser = null; f.browser.auth.currentUser = null; f.browser.employeeCenterAuthGeneration++; f.browser.clearSensitiveVaultView();
  }]) {
    const f = fixture(); await clean(f); f.seedApproval();
    const held = f.holdReply('download'), old = f.request(); await held.ready; change(f);
    const count = f.updates.length; held.release(); await old;
    assert.equal(f.updates.length, count); assert.equal(f.opened.length, 0);
  }
});

test('newer explicit status wins over an older download and stale file choices do not reuse loaded state', async () => {
  const f = fixture(); await clean(f); f.seedApproval();
  const held = f.holdReply('download'), old = f.request(); await held.ready;
  await f.status(); const state = latest(f); held.release(); await old;
  assert.equal(latest(f), state); assert.equal(f.opened.length, 0);
  const calls = f.calls.length; await f.journey.requestDownload(encodeURIComponent('quarantine/other-file.pdf'));
  assert.equal(f.calls.length, calls);
  f.purpose.value = 'A different business purpose'; await f.request(); assert.equal(f.calls.length, calls);
});

test('editing business purpose during a pending status or authorized download prevents stale publication', async () => {
  for (const route of ['status', 'download']) {
    const f = fixture(); await clean(f); f.seedApproval();
    const held = f.holdReply(route), pending = route === 'status' ? f.status() : f.request(); await held.ready;
    f.purpose.value = 'Changed purpose while reply was pending';
    const view = f.target.innerHTML, count = f.updates.length; held.release(); await pending;
    assert.equal(f.target.innerHTML, view); assert.equal(f.updates.length, count); assert.equal(f.opened.length, 0);
  }
});

test('purpose input A-B-A edits invalidate an older authorization even after the original text is restored', async () => {
  const f = fixture(); await clean(f); f.seedApproval(); const original = f.purpose.value;
  const held = f.holdReply('download'), pending = f.request(); await held.ready;
  f.changePurpose('Temporary changed purpose'); f.changePurpose(original);
  const count = f.updates.length; held.release(); await pending;
  assert.equal(f.opened.length, 0); assert.equal(f.updates.length, count);
});

test('lost approval acknowledgement stays unconfirmed until explicit readback and never resends automatically', async () => {
  const f = fixture(); await clean(f); const id = f.seedApproval({state: 'pending'}); f.account('admin-1'); await f.queue();
  const held = f.holdReply('approve-download', {loseAck: true}), pending = f.approve(id); await held.ready;
  assert.equal(f.approvals()[0].state, 'approved'); held.release(); await pending;
  assert.equal(latest(f).phase, 'unconfirmed'); await f.approve(id);
  assert.equal(f.calls.filter(x => x.route === 'approve-download').length, 1); assert.equal(f.opened.length, 0);
  await f.queue(); assert.equal(latest(f).count, 0);
  f.account('reviewer-1'); await f.status(); await f.request(); assert.equal(f.opened.length, 1);
});

test('server remains authoritative for self-approval, revoked access, unsafe changed files and disabled routes', async () => {
  const self = fixture(); await clean(self); self.account('admin-1'); await self.status(); await self.request();
  const id = self.approvals()[0].id; await self.queue(); await self.approve(id);
  assert.equal(latest(self).phase, 'unconfirmed'); assert.equal(self.approvals()[0].state, 'pending');
  for (const mutate of [f => f.scan('infected'), f => f.objects.get(f.path).generation = '124',
    f => f.profiles.get('reviewer-1').sensitiveVaultAccess = false, f => f.setMode('disabled')]) {
    const f = fixture(); await clean(f); f.seedApproval(); mutate(f); await f.request();
    assert.equal(f.opened.length, 0); assert.equal(latest(f).phase, 'unconfirmed');
    const calls = f.calls.length; await f.request(); assert.equal(f.calls.length, calls, 'readback required after uncertain/denied action');
  }
});

test('scan errors and ambiguous status stay locked; popup blockage is not reported as an opened download', async () => {
  for (const scan of ['pending', 'scanning', 'infected', 'manual-review', 'unsupported', 'error', 'timeout', 'unknown']) {
    const f = fixture(); await f.upload(); f.scan(scan); await f.status(); const calls = f.calls.length; await f.request();
    assert.equal(f.calls.length, calls); assert.equal(f.opened.length, 0);
  }
  const f = fixture(); await clean(f); f.seedApproval(); f.popupBlocked(); await f.request();
  assert.equal(latest(f).phase, 'open-unconfirmed'); assert.equal(f.opened.length, 0); assert.equal(f.signed.length, 1);
});
