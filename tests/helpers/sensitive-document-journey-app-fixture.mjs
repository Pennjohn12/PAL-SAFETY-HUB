// Offline actual-app composition. Transport, upload storage and scan transitions
// are synthetic. Reviewer routes execute the existing inactive server candidate.
// Before MAIN integration, exact return additions are overlaid in memory only.
// Once the page imports the controller, no return overlay is permitted.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {sensitiveVaultWorkflowCompositionFixture} from './sensitive-vault-workflow-composition-fixture.mjs';
import {createSensitiveUploadBatchRecovery} from '../../assets/js/security/sensitive-upload-batch-recovery.js';
const page = fs.readFileSync(new URL('../../projects.html', import.meta.url), 'utf8');
const moduleText = fs.readFileSync(new URL('../../assets/js/security/sensitive-document-journey.js', import.meta.url), 'utf8');
const recoveryText = fs.readFileSync(new URL('../../assets/js/security/sensitive-approval-recovery.js', import.meta.url), 'utf8');
const {createSensitiveDocumentJourney} = await import('data:text/javascript;base64,' + Buffer.from(moduleText).toString('base64'));
export const APP_RETURN_PATCHES = Object.freeze([
  ["    const generation = sensitiveVaultDownloadGeneration, authGeneration = employeeCenterAuthGeneration;", "    const generation = sensitiveVaultDownloadGeneration, authGeneration = employeeCenterAuthGeneration;\n    const purposeAtStart = String(document.getElementById('sensitive-vault-purpose')?.value || '').trim();"],
  ["      && authGeneration === employeeCenterAuthGeneration && currentUser?.uid === uid && auth.currentUser?.uid === uid", "      && authGeneration === employeeCenterAuthGeneration && currentUser?.uid === uid && auth.currentUser?.uid === uid\n      && String(document.getElementById('sensitive-vault-purpose')?.value || '').trim() === purposeAtStart"],
  ["      && generation === sensitiveVaultDownloadGeneration && authGeneration === employeeCenterAuthGeneration", "      && generation === sensitiveVaultDownloadGeneration && authGeneration === employeeCenterAuthGeneration\n      && String(document.getElementById('sensitive-vault-purpose')?.value || '').trim() === purpose"],
  ["      if (operation.current()) renderSensitiveVaultFiles(files);", "      if (operation.current()) { renderSensitiveVaultFiles(files); return { status: 'loaded', files }; }"],
  ["        if (current()) return loadSensitiveApprovalQueue();\n        return;", "        const refreshed = current() ? await loadSensitiveApprovalQueue() : undefined;\n        return { status: 'approval-required', approvalId: result.data.approvalId, approvals: refreshed?.approvals };"],
  ["      if (!popup && current()) toast('File delivery is unconfirmed. Reconcile approval status with PAL Office and refresh protected file status before any further download request.');", "      if (!popup && current()) toast('File delivery is unconfirmed. Reconcile approval status with PAL Office and refresh protected file status before any further download request.');\n      return { status: popup ? 'open-requested' : 'open-unconfirmed' };"],
  ["      if (operation.current()) await loadSensitiveVaultForReview();", "      const refreshed = operation.current() ? await loadSensitiveVaultForReview() : undefined;\n      return { status: 'pending-rescan', reviewId: result.data.reviewId, files: refreshed?.files };"],
  ["      if (operation.current() && document.getElementById('sensitive-vault-files') === target) target.innerHTML = html;", "      if (operation.current() && document.getElementById('sensitive-vault-files') === target) { target.innerHTML = html; return { status: 'loaded', approvals: rows }; }"],
  ["      if (operation.current()) await loadSensitiveApprovalQueue();", "      const refreshed = operation.current() ? await loadSensitiveApprovalQueue() : undefined;\n      return { status: 'approved', approvals: refreshed?.approvals };"],
]);
function section(source, start, end) {
  assert.equal(source.split(start).length, 2, start);
  const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
  assert.ok(b > a, end); return source.slice(a, b);
}
export function appJourneyReturnSource() {
  let source = section(page, '  function sensitiveVaultFileStatus(file) {', '  async function verifyExistingEmployeePayrollDocs(').replaceAll('\r\n', '\n');
  const mounted = page.includes('import { createSensitiveDocumentJourney }');
  for (const [before, after] of APP_RETURN_PATCHES) {
    if (source.includes(after)) continue;
    assert.equal(mounted, false, 'MAIN controller mount requires actual helper return contract; no synthetic overlay');
    assert.equal(source.split(before).length, 2, 'unique return contract anchor');
    source = source.replace(before, after);
  }
  return {source, contractOverlay: !mounted};
}
export function sensitiveDocumentJourneyAppFixture({recoveryEnabled = false, configureBrowser = () => {}} = {}) {
  const f = sensitiveVaultWorkflowCompositionFixture(), source = appJourneyReturnSource();
  const initial = f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0];
  const path = initial.path, identity = {...initial.objectIdentity};
  f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles = [];
  const c = f.browser, updates = [], uploadCalls = [];
  let uploadActive = true, uploadGeneration = 0, uploadFailure, heldUpload, popupBlocked = false;
  c.publicNewHireIntakeId = 'intake-1'; c.publicNewHireAccessToken = 'synthetic-public-capability';
  const oldElement = c.document.getElementById, journeyStatus = {textContent: ''}, uploadStatus = {textContent: ''};
  c.document.getElementById = id => id === 'synthetic-file' ? {files: [{name: 'synthetic.pdf', size: 9, type: 'application/pdf'}]}
    : id === 'sensitive-document-journey-status' ? journeyStatus : id === 'public-payroll-id-journey' ? uploadStatus : oldElement(id);
  c.validateNewHireUploadFile = () => '';
  c.newHireUploadMetadata = file => ({contentType: file.type});
  c.setTimeout = resolve => {resolve(); return 1;};
  c.createPublicIntakeUploadV2Callable = async request => {
    uploadCalls.push({stage: 'grant', intakeId: request.intakeId, folder: request.folder});
    assert.equal(request.token, 'synthetic-public-capability'); assert.equal(request.folder, 'payrollIdUploads');
    return {data: {uploadUrl: 'https://example.invalid/synthetic-put', authorizationId: 'synthetic-grant', grantToken: 'synthetic-grant-secret', path, contentType: 'application/pdf'}};
  };
  c.uploadNewHireFileResumable = async (url, file) => {
    assert.equal(url, 'https://example.invalid/synthetic-put'); assert.equal(file.size, 9);
    uploadCalls.push({stage: 'put'});
    if (heldUpload) {heldUpload.ready(); await heldUpload.promise;}
  };
  c.finalizePublicIntakeUploadV2Callable = async request => {
    uploadCalls.push({stage: 'finalize'}); assert.equal(request.authorizationId, 'synthetic-grant'); assert.equal(request.grantToken, 'synthetic-grant-secret');
    const record = {...initial, objectIdentity: {...identity}, securityStatus: 'quarantined', malwareScanStatus: 'pending', downloadable: false};
    f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles = [record];
    if (uploadFailure) throw Object.assign(Error('PRIVATE synthetic lost finalize acknowledgement'), {code: 'failed-precondition'});
    return {data: {status: 'quarantined', record: JSON.parse(JSON.stringify(record)), totalCount: 1}};
  };
  const originalOpen = c.window.open;
  c.window.open = (...args) => { if (popupBlocked) return null; return originalOpen(...args); };
  vm.runInContext(source.source + '\n' + section(page, '  function isTransientIntakeConfirmationError(error) {', '  async function saveNewHireCertUploads()'), c, {timeout: 1000});
  function captureReviewContext(adminOnly) {
    const uid = c.currentUser?.uid, generation = c.employeeCenterAuthGeneration, intakeId = c.currentReviewIntake()?.id, purpose = f.purpose.value;
    return {current: () => Boolean(uid && intakeId && purpose.length >= 12 && c.currentUser?.uid === uid && c.auth.currentUser?.uid === uid
      && c.employeeCenterAuthGeneration === generation && c.currentReviewIntake()?.id === intakeId && f.purpose.value === purpose
      && c.isOfficeRole() && (!adminOnly || c.isAdminRole()) && c.document.getElementById('modal-newhire-review')?.classList.contains('open'))};
  }
  let ports = {
    captureUploadContext: () => {const generation = uploadGeneration, authGeneration = c.employeeCenterAuthGeneration;
      return {current: () => uploadActive && uploadGeneration === generation && c.employeeCenterAuthGeneration === authGeneration};},
    captureReviewContext,
    upload: (...args) => c.uploadNewHireFormFile(...args), loadStatus: () => c.loadSensitiveVaultForReview(),
    loadApprovals: () => c.loadSensitiveApprovalQueue(), approve: (...args) => c.approveSensitiveQueueItem(...args),
    requestDownload: encoded => c.requestSensitiveVaultDownload(encoded), requestReview: encoded => c.requestSensitiveFalsePositiveReview(encoded),
    publish: value => updates.push(value)
  };
  let journey;
  if (source.contractOverlay) {
    journey = createSensitiveDocumentJourney(ports);
    // Pre-integration candidate only: model the explicit invalidation hook.
    const clear = c.clearSensitiveVaultView;
    c.clearSensitiveVaultView = () => {journey.clear('review'); clear();};
  } else {
    // MAIN qualification executes its actual mount and exported click mappings.
    // Observe the fixed-text publisher without replacing any action/context port.
    c.sensitiveVaultPurpose = () => f.purpose.value.trim();
    c.PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED = recoveryEnabled;
    c.PAL_IS_STAGING = true;
    c.currentProject = null;
    c.linkedHistoryApp = {options: {projectId: 'pal-safety-hub-staging'}};
    c.auth.app = c.linkedHistoryApp;
    c.linkedHistoryGetFunctions = () => assert.fail('Inactive page must not construct recovery SDK');
    c.linkedHistoryCallable = () => assert.fail('Inactive page must not construct recovery callable');
    c.onIdTokenChanged = (auth, callback) => {assert.equal(auth, c.auth); c.__tokenChanged = callback;};
    Object.assign(c, vm.runInContext('(() => {' + recoveryText.replaceAll('export function ', 'function ')
      + '; return {createSensitiveApprovalRecovery,createSensitiveApprovalRecoverySdkPort};})()', c));
    const mountedJourneyFactory = vm.runInContext('(() => {' + moduleText.replaceAll('export function ', 'function ')
      + '; return createSensitiveDocumentJourney;})()', c);
    configureBrowser(c, f);
    c.createSensitiveUploadBatchRecovery = createSensitiveUploadBatchRecovery;
    c.createSensitiveDocumentJourney = incoming => {
      ports = incoming; const publish = ports.publish;
      ports.publish = state => {updates.push(state); publish(state);};
      return mountedJourneyFactory(ports);
    };
    const mount = section(page, '  // P6_APPROVAL_RECOVERY_MOUNT_BEGIN', '  window.finalSubmitPublicNewHirePacket =');
    vm.runInContext(mount + '\nglobalThis.__documentJourney = sensitiveDocumentJourney;', c, {timeout: 1000});
    journey = c.__documentJourney;
    for (const name of ['loadSensitiveVaultForReview', 'loadSensitiveApprovalQueue', 'approveSensitiveQueueItem', 'requestSensitiveVaultDownload', 'requestSensitiveFalsePositiveReview']) assert.equal(typeof c.window[name], 'function');
    assert.ok(page.includes('await sensitiveUploadBatchRecovery.run(inputs, notes,')
      && mount.includes('upload: (...args) => sensitiveDocumentJourney.upload(...args)'), 'actual payroll form must invoke recovery connected to the journey controller');
    assert.ok(page.includes('id="public-payroll-id-journey"') && page.includes('id="sensitive-document-journey-status"'), 'actual app status targets');
    assert.ok(page.includes('oninput="invalidateSensitiveDocumentJourneyReview()"'), 'purpose input invalidates the shared epoch even for A-B-A edits');
  }
  return {...f, journey, updates, uploadCalls, path, ports,
    tokenChanged: () => c.__tokenChanged?.(),
    scope: {...f.scope, contractOverlay: source.contractOverlay, uploadStorageAndScanSynthetic: true},
    upload: () => journey.upload('synthetic-file', 'Social Security Card', 'payrollIdUploads'),
    status: () => source.contractOverlay ? journey.loadStatus() : c.window.loadSensitiveVaultForReview(),
    queue: () => source.contractOverlay ? journey.loadApprovals() : c.window.loadSensitiveApprovalQueue(),
    request: () => source.contractOverlay ? journey.requestDownload(encodeURIComponent(path)) : c.window.requestSensitiveVaultDownload(encodeURIComponent(path)),
    approve: approvalId => source.contractOverlay ? journey.approve('download', approvalId) : c.window.approveSensitiveQueueItem('download', approvalId),
    scan: status => {f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles[0].malwareScanStatus = status;},
    loseUploadAcknowledgement: () => {uploadFailure = true;}, popupBlocked: () => {popupBlocked = true;},
    changePurpose(value) {
      f.purpose.value = value;
      if (source.contractOverlay) {c.invalidateSensitiveVaultDownload(); journey.clear('review');}
      else c.window.invalidateSensitiveDocumentJourneyReview();
    },
    revokePublic: () => {uploadActive = false; uploadGeneration++; c.publicNewHireAccessToken = ''; journey.clear('upload');},
    holdUpload() {let ready, release; const readyPromise = new Promise(resolve => {ready = resolve;}); const promise = new Promise(resolve => {release = resolve;});
      heldUpload = {ready, promise}; return {ready: readyPromise, release};}
  };
}
