// Offline composition: actual saved-page callers/mount and actual 44-file host.
// DOM, Auth, OIDC/PEM/HTTPS, Storage, signing and window.open are models only.
// No browser engine, real identity, live service or delivered download is proven.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';

const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {
  assert.equal(page.split(start).length, 2, 'unique source start: ' + start);
  const a = page.indexOf(start), b = page.indexOf(end, a + start.length);
  assert.ok(b > a, 'source end: ' + end); return page.slice(a, b);
}
async function appModule(name) {
  return import('data:text/javascript;base64,' + Buffer.from(fs.readFileSync(new URL('../assets/js/security/' + name, import.meta.url))).toString('base64'));
}
const {createSensitiveDocumentJourney} = await appModule('sensitive-document-journey.js');
const {createSensitiveUploadBatchRecovery} = await appModule('sensitive-upload-batch-recovery.js');
const {createSensitiveApprovalRecovery,createSensitiveApprovalRecoverySdkPort} = await appModule('sensitive-approval-recovery.js');
const reviewSource = section('  function sensitiveVaultPurpose() {', '  async function verifyExistingEmployeePayrollDocs(');
const mountSource = section('  // P6_APPROVAL_RECOVERY_MOUNT_BEGIN', '  window.finalSubmitPublicNewHirePacket =');
const purpose = 'Synthetic payroll identity review';

function reviewerBrowser(server, auth) {
  const calls = [], opened = [], messages = [], errors = [], nodes = new Map();
  let html = '', text = '';
  const target = {get innerHTML() {return html;}, set innerHTML(value) {html = String(value); text = '';},
    get textContent() {return text;}, set textContent(value) {text = String(value); html = '';}};
  nodes.set('sensitive-vault-files', target);
  nodes.set('sensitive-vault-purpose', {value: purpose});
  nodes.set('sensitive-document-journey-status', {textContent: ''});
  nodes.set('modal-newhire-review', {classList: {contains: name => name === 'open'}});
  const profile = () => server.rows.get('users/' + auth.uid);
  const rpc = route => async data => {
    // The modeled transport supplies Auth independently of the browser data.
    // Actual host handlers produce every response; no success contract overlay.
    const entry = {route, uid: auth.uid, data: structuredClone(data)}; calls.push(entry);
    try {entry.result = await server.routes[route]({auth: structuredClone(auth), data: entry.data}); return {data: entry.result};}
    catch (error) {entry.error = error; throw error;}
  };
  const c = vm.createContext({currentUser: {uid: auth.uid}, auth: {currentUser: {uid: auth.uid}}, employeeCenterAuthGeneration: 0,
    currentReviewIntake: () => ({id: 'intake-1'}),
    isOfficeRole: () => ['office', 'admin'].includes(profile()?.role), isAdminRole: () => profile()?.role === 'admin',
    document: {getElementById: id => nodes.get(id)},
    window: {open: (...args) => {opened.push(args); return {}; }},
    toast: value => messages.push(value), console: {error: (...args) => errors.push(args)},
    esc: value => String(value ?? '').replace(/[&<>"']/g, '_'),
    createSensitiveDocumentJourney, createSensitiveUploadBatchRecovery, createSensitiveApprovalRecovery, createSensitiveApprovalRecoverySdkPort,
    PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED: false, PAL_IS_STAGING: true, currentProject: null, sensitiveApprovalRecoveryContextGeneration: 0,
    linkedHistoryApp: {options: {projectId: 'pal-safety-hub-staging'}},
    linkedHistoryGetFunctions: () => assert.fail('Inactive recovery must not construct Functions'),
    linkedHistoryCallable: () => assert.fail('Inactive recovery must not construct an inspection callable'),
    getSensitiveIntakeVaultV1Callable: rpc('getSensitiveIntakeVaultV1'),
    listSensitiveVaultApprovalsV1Callable: rpc('listSensitiveVaultApprovalsV1'),
    requestSensitiveIntakeDownloadV1Callable: rpc('requestSensitiveIntakeDownloadV1'),
    approveSensitiveIntakeDownloadV1Callable: rpc('approveSensitiveIntakeDownloadV1')});
  c.auth.app = c.linkedHistoryApp;
  vm.runInContext('let sensitiveVaultDownloadGeneration = 0, selectedSensitiveVaultDownload = null;\n' + reviewSource + mountSource, c, {timeout: 1000});
  for (const name of ['loadSensitiveVaultForReview', 'loadSensitiveApprovalQueue', 'approveSensitiveQueueItem', 'requestSensitiveVaultDownload']) assert.equal(typeof c.window[name], 'function');
  return {calls, opened, messages, errors, nodes, target,
    status: () => c.window.loadSensitiveVaultForReview(), queue: () => c.window.loadSensitiveApprovalQueue(),
    request: path => c.window.requestSensitiveVaultDownload(encodeURIComponent(path)),
    approve: id => c.window.approveSensitiveQueueItem('download', id)};
}

test('actual browser review callers enforce clean status and independent approval before same-host protected download', async () => {
  const server = createDocumentReviewFixture(), bytes = Buffer.from('%PDF-1.7\n% synthetic review journey\n%%EOF\n');
  // Real host issuance/finalization prepare this review seam. Browser upload/XHR
  // composition is separately covered by package6-document-browser-journey.
  const grant = await server.routes.createPublicIntakeUploadV2({data: {...server.request.data,
    folder: 'payrollIdUploads', name: 'synthetic-review.pdf', type: 'Social Security Card', contentType: 'application/pdf', size: bytes.length}});
  await server.put(grant.uploadUrl, bytes, 'application/pdf');
  await server.routes.finalizePublicIntakeUploadV2({data: {...server.request.data, authorizationId: grant.authorizationId, grantToken: grant.grantToken}});
  const office = reviewerBrowser(server, server.reviewerAuth()), admin = reviewerBrowser(server, server.adminAuth());
  const downloads = browser => browser.calls.filter(call => call.route === 'requestSensitiveIntakeDownloadV1');

  const held = await office.status(); assert.equal(held.counts.held, 1); assert.equal(held.counts.clean, 0);
  assert.doesNotMatch(office.target.innerHTML, /Request Protected Download/);
  await office.request(grant.path); assert.equal(downloads(office).length, 0); assert.equal(server.reviewCounts().downloads, 0);
  assert.deepEqual(await server.scan(grant.authorizationId), {code: 200, body: {status: 'clean'}});
  const clean = await office.status(); assert.equal(clean.counts.clean, 1); assert.equal(clean.counts.held, 0);
  assert.match(office.target.innerHTML, /Request Protected Download/);
  assert.equal(server.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].downloadable, false);

  const request = office.request(grant.path); await office.request(grant.path);
  const pending = await request; assert.equal(pending.phase, 'approval-required');
  assert.equal(downloads(office).length, 1, 'repeated in-flight request is not dispatched');
  const requestReply = downloads(office)[0].result, approvalId = requestReply.approvalId;
  assert.equal(requestReply.status, 'approval-required'); assert.equal(Object.hasOwn(requestReply, 'url'), false);
  assert.equal(server.reviewCounts().approvals, 1); assert.equal(server.reviewCounts().downloads, 0);
  assert.equal(office.opened.length, 0); assert.equal(admin.opened.length, 0);
  assert.equal(office.calls.some(call => call.route === 'listSensitiveVaultApprovalsV1'), false, 'Office requester does not dispatch Admin-only queue');
  await office.request(grant.path); assert.equal(downloads(office).length, 1, 'acknowledged pending selection stays retired until explicit status refresh');

  const queue = await admin.queue(); assert.equal(queue.phase, 'approvals'); assert.equal(queue.count, 1);
  assert.match(admin.target.innerHTML, /Approve as Independent Admin/);
  assert.ok(admin.target.innerHTML.includes(approvalId));
  const approving = admin.approve(approvalId); await admin.approve(approvalId);
  const approved = await approving; assert.equal(approved.phase, 'approved');
  assert.equal(admin.calls.filter(call => call.route === 'approveSensitiveIntakeDownloadV1').length, 1, 'in-flight approval click does not resend');
  assert.equal(server.rows.get('sensitiveDownloadApprovals/' + approvalId).state, 'approved');
  assert.equal(server.reviewCounts().downloads, 0); assert.equal(admin.opened.length, 0); assert.equal(office.opened.length, 0);
  await office.request(grant.path); assert.equal(downloads(office).length, 1, 'approval alone does not revive retired requester action');

  assert.equal((await office.status()).counts.clean, 1);
  const downloading = office.request(grant.path); await office.request(grant.path);
  const opened = await downloading; assert.equal(opened.phase, 'open-requested');
  assert.equal(downloads(office).length, 2); assert.equal(server.reviewCounts().downloads, 1);
  const reply = downloads(office)[1].result; assert.equal(reply.status, 'authorized');
  assert.match(reply.url, /^https:\/\/download\.example\.invalid\/modeled-generation-/);
  assert.deepEqual(office.opened, [[reply.url, '_blank', 'noopener']]);
  assert.match(office.nodes.get('sensitive-document-journey-status').textContent, /Delivery has not been verified/);
  const approval = server.rows.get('sensitiveDownloadApprovals/' + approvalId);
  assert.equal(approval.state, 'consumed'); assert.equal(approval.requesterUid, server.reviewerAuth().uid);
  assert.equal(approval.approverUid, server.adminAuth().uid); assert.notEqual(approval.requesterUid, approval.approverUid);
  const audit = [...server.rows].filter(([path]) => path.startsWith('sensitiveVaultAuditEvents/')).map(([, row]) => row);
  assert.ok(audit.some(row => row.action === 'scan-result'));
  assert.ok(audit.some(row => row.action === 'vault-download' && row.decision === 'allowed'));
  assert.equal(server.counts().uploadSessions, 1); assert.equal(server.counts().puts, 1); assert.equal(server.counts().recordedUploads, 1);
  assert.equal(server.counts().copies, 1); assert.equal(server.counts().deleteAttempts, 0);
  assert.equal(server.reviewCounts().approvals, 1); assert.equal(server.reviewCounts().certificateRequests, 1);
  assert.equal(Object.hasOwn(server.rows.get('newHireIntakes/intake-1'), 'payrollIdFiles'), false);
  assert.equal([...office.calls, ...admin.calls].some(call => call.error), false);
  assert.equal(office.errors.length, 0); assert.equal(admin.errors.length, 0);
});
