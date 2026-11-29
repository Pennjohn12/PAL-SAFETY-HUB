import test from 'node:test';
import assert from 'node:assert/strict';
import {sensitiveDocumentJourneyAppFixture as fixture} from './helpers/sensitive-document-journey-app-fixture.mjs';
async function clean(f) {await f.upload(); f.scan('clean'); await f.status();}

test('Office requester cannot enqueue duplicate approval requests from a completed pending action', async () => {
  const f = fixture(); await clean(f); assert.equal(f.browser.isAdminRole(), false);
  await f.request(); assert.equal(f.updates.at(-1).phase, 'approval-required');
  assert.equal(f.approvals().length, 1); assert.equal(f.calls.filter(x => x.route === 'queue').length, 0);
  await f.request(); await f.request();
  assert.equal(f.calls.filter(x => x.route === 'download').length, 1);
  assert.equal(f.approvals().length, 1); assert.equal(f.opened.length, 0);
});

test('explicit readback after independent approval reconnects the original requester to protected download', async () => {
  const f = fixture(); await clean(f); await f.request();
  const id = f.approvals()[0].id;
  f.account('admin-1'); await f.queue(); await f.approve(id);
  f.account('reviewer-1'); await f.request(); assert.equal(f.opened.length, 0);
  await f.status(); await f.request();
  assert.equal(f.updates.at(-1).phase, 'open-requested');
  assert.equal(f.opened.length, 1); assert.equal(f.approvals().length, 1);
  assert.equal(f.approvals()[0].state, 'consumed'); f.assertAuditChain();
});

test('retiring an acknowledged approval action does not disable another independently loaded clean file', async () => {
  const f = fixture(); await clean(f);
  const rows = f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles;
  const otherPath = f.path.replace('synthetic.pdf', 'other.pdf');
  rows.push({...rows[0], path: otherPath, objectIdentity: {...rows[0].objectIdentity, path: otherPath}});
  f.objects.set(otherPath, {...f.objects.get(f.path)});
  await f.status(); await f.request(); await f.request();
  await f.journey.requestDownload(encodeURIComponent(otherPath));
  await f.journey.requestDownload(encodeURIComponent(otherPath));
  assert.equal(f.calls.filter(x => x.route === 'download').length, 2);
  assert.deepEqual(f.approvals().map(row => row.path), [f.path, otherPath]);
  assert.equal(f.opened.length, 0);
});

test('only an explicit protected-status refresh rearms the pending file; no hidden queue, retry or release', async () => {
  const f = fixture(); await clean(f); await f.request();
  const count = f.calls.length; await f.request();
  assert.equal(f.calls.length, count); assert.equal(f.signed.length, 0);
  assert.match(f.updates.at(-1).message, /Refresh protected status after approval/);
  // A synthetic independent decision occurs without changing the browser account.
  const row = f.rows.get('sensitiveDownloadApprovals/' + f.approvals()[0].id);
  row.state = 'approved'; row.approverUid = 'admin-1';
  await f.request(); assert.equal(f.calls.length, count);
  await f.status(); await f.request();
  assert.equal(f.calls.filter(x => x.route === 'queue').length, 0);
  assert.equal(f.calls.filter(x => x.route === 'download').length, 2);
  assert.equal(f.opened.length, 1); assert.equal(f.approvals().length, 1);
});

test('status refresh during acknowledged or uncertain mutation cannot rearm a duplicate approval', async () => {
  for (const loseAck of [false, true]) {
    const f = fixture(); await clean(f);
    const held = f.holdReply('download', {loseAck}), pending = f.request(); await held.ready;
    await f.status(); assert.equal(f.updates.at(-1).phase, 'refresh-required');
    held.release(); await pending; await f.request();
    assert.equal(f.calls.filter(x => x.route === 'download').length, 1);
    assert.equal(f.approvals().length, 1); assert.equal(f.opened.length, 0);
    const approval = f.rows.get('sensitiveDownloadApprovals/' + f.approvals()[0].id);
    approval.state = 'approved'; approval.approverUid = 'admin-1';
    await f.status(); await f.request();
    assert.equal(f.opened.length, 1); assert.equal(f.approvals().length, 1);
  }
});

test('a read started during mutation remains unusable when its response arrives after settlement', async () => {
  const f = fixture(); await clean(f);
  const write = f.holdReply('download'), pending = f.request(); await write.ready;
  const read = f.holdReply('status'), refreshing = f.status(); await read.ready;
  write.release(); await pending; read.release(); await refreshing;
  assert.equal(f.updates.at(-1).phase, 'refresh-required'); await f.request();
  assert.equal(f.calls.filter(x => x.route === 'download').length, 1);
  assert.equal(f.approvals().length, 1); assert.equal(f.opened.length, 0);
});

test('queue refresh overlapping an Admin mutation cannot rearm another approval until fresh readback', async () => {
  const f = fixture(); await clean(f);
  const first = f.seedApproval({state: 'pending'}), second = f.seedApproval({state: 'pending'});
  f.account('admin-1'); await f.queue();
  const held = f.holdReply('approve-download'), approving = f.approve(first); await held.ready;
  await f.queue(); assert.equal(f.updates.at(-1).phase, 'refresh-required');
  held.release(); await approving; await f.approve(second);
  assert.equal(f.calls.filter(x => x.route === 'approve-download').length, 1);
  assert.equal(f.approvals().find(row => row.id === second).state, 'pending');
  await f.queue(); await f.approve(second);
  assert.equal(f.calls.filter(x => x.route === 'approve-download').length, 2);
  assert.equal(f.approvals().find(row => row.id === second).state, 'approved');
  assert.equal(f.opened.length, 0);
});
