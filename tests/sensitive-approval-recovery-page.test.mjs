// Actual saved-page mount/handlers + current lock host; injected memory only.
// No native SDK, Auth, HTTP, browser engine, filesystem journal or live data.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {sensitiveDocumentJourneyAppFixture} from './helpers/sensitive-document-journey-app-fixture.mjs';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
const parent = new URL('./package6-document-download-lock-source.test.mjs', import.meta.url);
const fixtureText = fs.readFileSync(parent, 'utf8');
assert.equal(createHash('sha256').update(fixtureText).digest('hex'), 'afcf083e91fdcea0ae7be26d36b4964307a4f40aab9f6a6202aee0d32e36123e');
const stop = fixtureText.indexOf('async function ready()'); assert.ok(stop > 0);
const prefix = fixtureText.slice(0, stop).replace(/from '([^']+)'/g, (all, spec) => spec.startsWith('.') ? `from '${new URL(spec, parent).href}'` : all);
const {fixture: currentHost} = await import('data:text/javascript;base64,' + Buffer.from(prefix + '\nexport {fixture};').toString('base64'));
const deferred = () => {let resolve; const promise = new Promise(r => {resolve = r;}); return {promise, resolve};};

async function setup({enabled = true} = {}) {
  const host = currentHost(), auth = host.reviewerAuth(), calls = [], sdk = [];
  let intakeId = host.intakeId, hold = null, hook = () => {};
  const grant = await host.routes.createPublicIntakeUploadV2({data: {...host.publicRequest.data,
    folder: 'payrollIdUploads', name: 'synthetic.pdf', type: 'Social Security Card', contentType: 'application/pdf', size: 9}});
  await host.put(grant.uploadUrl, Buffer.from('%PDF-test'), 'application/pdf');
  await host.routes.finalizePublicIntakeUploadV2({data: {...host.publicRequest.data, authorizationId: grant.authorizationId, grantToken: grant.grantToken}});
  await host.scan(grant.authorizationId);
  const app = sensitiveDocumentJourneyAppFixture({recoveryEnabled: enabled, configureBrowser(c) {
    c.currentUser = {uid: auth.uid}; c.auth.currentUser = {uid: auth.uid};
    c.currentReviewIntake = () => ({id: intakeId}); c.isOfficeRole = () => true; c.isAdminRole = () => false;
    const clone = vm.runInContext('(text) => JSON.parse(text)', c);
    const rpc = route => async data => {
      calls.push(route);
      const result = await host.routes[route]({auth, data: JSON.parse(JSON.stringify(data))});
      if (hold?.route === route) {const current = hold; hold = null; current.ready.resolve(); await current.release.promise;}
      return clone(JSON.stringify({data: result}));
    };
    c.getSensitiveIntakeVaultV1Callable = rpc('getSensitiveIntakeVaultV1');
    c.requestSensitiveIntakeDownloadV1Callable = rpc('requestSensitiveIntakeDownloadV1');
    c.linkedHistoryGetFunctions = (instance, region) => {
      sdk.push('functions'); assert.equal(instance, c.linkedHistoryApp); assert.equal(region, 'us-central1'); hook(); return {};
    };
    c.linkedHistoryCallable = (_functions, route) => {
      sdk.push('callable'); assert.equal(route, 'inspectSensitiveDownloadApprovalV1'); return rpc(route);
    };
  }});
  const request = () => app.browser.window.requestSensitiveVaultDownload(encodeURIComponent(grant.path));
  const recover = () => app.browser.window.recoverSensitiveDownloadApproval();
  await app.status(); await request();
  const approvalPath = [...host.rows.keys()].find(p => p.startsWith('sensitiveDownloadApprovals/'));
  assert.ok(approvalPath); assert.equal(host.rows.get(approvalPath).state, 'pending');
  assert.equal(sdk.length, 0, 'status and approval request never inspect automatically');
  return {host, app, grant, calls, sdk, request, recover, approvalPath,
    approve: () => host.routes.approveSensitiveIntakeDownloadV1({auth: host.adminAuth(), data: {approvalId: approvalPath.split('/')[1]}}),
    setIntake(value) {intakeId = value;}, beforeSdk(fn) {hook = fn;},
    holdReply(route) {const item = {route, ready: deferred(), release: deferred()}; hold = item; return {ready: item.ready.promise, release: item.release.resolve};}
  };
}

test('saved page keeps recovery hidden and inert behind its own default-false gate', async () => {
  assert.match(page, /const PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED = false;/);
  assert.match(page, /sensitiveApprovalRecoveryEnabled\(\) \? '<button[^\n]+onclick="recoverSensitiveDownloadApproval\(\)"/);
  const x = await setup({enabled: false}), writes = x.host.mutations.length;
  await x.recover(); assert.equal(x.sdk.length, 0); assert.equal(x.host.mutations.length, writes);
  assert.equal(x.app.browser.__tokenChanged, undefined);
});

test('actual page retains acknowledged approval across status refresh and reconciles lost consumption reply explicitly', async () => {
  const x = await setup(), objects = x.host.objectEntries();
  const before = x.host.mutations.length;
  const pending = await x.recover(); assert.equal(pending.state, 'pending');
  assert.equal(x.host.mutations.length - before, 2);
  await x.approve(); await x.app.status(); x.host.failure('after');
  await x.request(); assert.equal(x.host.rows.get(x.approvalPath).state, 'consumed');
  assert.equal(x.app.opened.length, 0); const calls = x.calls.length;
  await x.request(); assert.equal(x.calls.length, calls, 'no stale or automatic resend');
  const count = x.host.mutations.length, result = await x.recover();
  assert.equal(result.state, 'consumed'); assert.equal(result.downloadAuthorized, false); assert.equal(result.deliveryConfirmed, false);
  assert.equal(x.host.mutations.length - count, 2, 'actual current server audit writes only');
  assert.deepEqual(x.host.objectEntries(), objects); assert.equal(x.host.counts().deleteAttempts, 0);
  assert.equal(x.host.reviewCounts().approvals, 1);
  assert.doesNotMatch(x.app.target.textContent + x.app.messages.join('') + x.app.browser.document.getElementById('sensitive-document-journey-status').textContent,
    /approval-model|https:\/\/|PRIVATE/);
});

test('actual blocked-popup advice requires reconciliation and never encourages repeating the download', async () => {
  const x = await setup(); await x.approve(); await x.app.status(); x.app.popupBlocked(); await x.request();
  const calls = x.calls.length; await x.request(); assert.equal(x.calls.length, calls);
  assert.equal((await x.recover()).state, 'consumed');
  assert.match(x.app.messages.at(-1), /delivery is unconfirmed.*Reconcile approval status.*refresh protected file status/);
  assert.doesNotMatch(x.app.messages.at(-1), /Allow popups and request/);
});

function navigationEntry(c, name, end) {
  const start = page.indexOf(`function ${name}(`); assert.ok(start > 0);
  const body = page.indexOf('{', start), stop = page.indexOf(end, body); assert.ok(stop > body);
  // Execute the saved handler's exact synchronous invalidation prefix before
  // unrelated navigation/DOM work; this is not browser navigation acceptance.
  vm.runInContext(page.slice(body + 1, stop), c);
}
const changes = {
  'purpose A-B-A': x => {const value = x.app.purpose.value; x.app.changePurpose('Another valid business purpose'); x.app.changePurpose(value);},
  'intake A-B-A': x => {navigationEntry(x.app.browser, 'openNewHireReview', '    const x ='); x.setIntake('other-intake');
    navigationEntry(x.app.browser, 'openNewHireReview', '    const x ='); x.setIntake(x.host.intakeId);},
  'project A-B-A': x => {navigationEntry(x.app.browser, 'openProject', '    closeProtectedPayrollReview'); x.app.browser.currentProject = {id: 'other-project'};
    navigationEntry(x.app.browser, 'backToProjects', '    closeProtectedPayrollReview'); x.app.browser.currentProject = null;},
  'same-account token change': x => x.app.tokenChanged(),
  'modal close': x => x.app.close(),
  'logout': x => {x.app.browser.currentUser = null; x.app.browser.auth.currentUser = null; x.app.browser.clearSensitiveVaultView();},
  'Firebase project change': x => {x.app.browser.linkedHistoryApp.options.projectId = 'other-project';},
  'auth app mismatch': x => {x.app.browser.auth.app = {options: {projectId: 'pal-safety-hub-staging'}};},
  'role revoked': x => {x.app.browser.isOfficeRole = () => false;}
};
test('saved-page context hooks reject delayed approval inspection after every relevant transition', async () => {
  for (const [name, change] of Object.entries(changes)) {
    const x = await setup(), held = x.holdReply('inspectSensitiveDownloadApprovalV1'), pending = x.recover(); await held.ready;
    change(x); const display = x.app.browser.document.getElementById('sensitive-document-journey-status').textContent;
    held.release(); assert.equal(await pending, undefined, name);
    assert.equal(x.app.browser.document.getElementById('sensitive-document-journey-status').textContent, display, name);
    const calls = x.calls.length; await x.recover(); assert.equal(x.calls.length, calls, name);
  }
});

test('actual token event rejects delayed consumption reply and reentrant SDK construction before dispatch', async () => {
  const x = await setup(); await x.approve(); await x.app.status();
  const held = x.holdReply('requestSensitiveIntakeDownloadV1'), pending = x.request(); await held.ready;
  x.app.tokenChanged(); held.release(); await pending; assert.equal(x.app.opened.length, 0);
  const calls = x.calls.length; await x.recover(); assert.equal(x.calls.length, calls);
  const reentrant = await setup(); reentrant.beforeSdk(() => reentrant.app.tokenChanged());
  await reentrant.recover(); assert.deepEqual(reentrant.sdk, ['functions']);
  assert.equal(reentrant.calls.includes('inspectSensitiveDownloadApprovalV1'), false);
});
