// Offline composition only: actual page/host code, synthetic DOM/XHR/storage.
// No real browser, SDK, HTTP, Auth, malware scan, approval or download evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createDocumentJourneyFixture} from './helpers/package6-document-journey-fixture.mjs';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
async function moduleSource(name) {return import('data:text/javascript;base64,' + Buffer.from(fs.readFileSync(new URL('../assets/js/security/' + name, import.meta.url))).toString('base64'));}
const {createSensitiveDocumentJourney} = await moduleSource('sensitive-document-journey.js');
const {createSensitiveUploadBatchRecovery} = await moduleSource('sensitive-upload-batch-recovery.js');
const {createSensitiveApprovalRecovery,createSensitiveApprovalRecoverySdkPort} = await moduleSource('sensitive-approval-recovery.js');
const uploadSource = section('  const NEW_HIRE_UPLOAD_MAX_BYTES =', '  function newHireFileLinkHTML(')
  + section('  function uploadNewHireFileResumable(', '  function certificationFileHTML(')
  + section('  function isTransientIntakeConfirmationError(', '  async function saveNewHireCertUploads()');
const mountSource = section('  // P6_APPROVAL_RECOVERY_MOUNT_BEGIN', '  window.loadSensitiveVaultForReview =');
function browserFixture({loseFirstAck = false} = {}) {
  const server = createDocumentJourneyFixture(), nodes = new Map(), timers = new Map(), delays = [], calls = [], replies = [], xhrSends = [], xhrErrors = [], clears = [];
  const bytes = Buffer.from('%PDF-1.7\n% synthetic browser journey fixture\n%%EOF\n'); let timerId = 0, firstCommitSnapshot;
  const state = () => JSON.stringify({counts: server.counts(), rows: [...server.rows], objects: server.objectEntries()});
  const fileReads = new Map();
  const file = name => Object.freeze({name, type: 'application/pdf', size: bytes.length, async arrayBuffer() {
    fileReads.set(name, (fileReads.get(name) || 0) + 1); return Uint8Array.from(bytes).buffer;
  }});
  const firstFile = file('synthetic-first.pdf'), otherFile = file('synthetic-other.pdf');
  const firstId = 'newhire-payroll-driver-id', otherId = 'newhire-payroll-ss-card';
  const input = (id, selected) => {let value = 'selected'; const node = {files: [selected]};
    Object.defineProperty(node, 'value', {get: () => value, set: next => {value = next; if (next === '') {clears.push({id, file: node.files[0]}); node.files = [];}}}); return node;};
  nodes.set(firstId, input(firstId, firstFile)); nodes.set(otherId, input(otherId, otherFile));
  nodes.set('public-payroll-id-journey', {textContent: ''});
  class MemoryXHR {
    constructor() {this.listeners = new Map(); this.progress = undefined; this.headers = new Map();
      this.upload = {addEventListener: (type, callback) => {assert.equal(type, 'progress'); this.progress = callback;}};}
    addEventListener(type, callback) {assert.ok(['load', 'error'].includes(type)); this.listeners.set(type, callback);}
    open(method, url) {assert.equal(method, 'PUT'); this.url = url;}
    setRequestHeader(name, value) {assert.equal(name, 'Content-Type'); this.headers.set(name, value);}
    send(selected) {
      xhrSends.push({url: this.url, file: selected, contentType: this.headers.get('Content-Type')});
      Promise.resolve().then(async () => {
        const result = await server.put(this.url, selected, this.headers.get('Content-Type'));
        this.progress?.({lengthComputable: true, loaded: selected.size, total: selected.size});
        this.status = result.status; this.listeners.get('load')();
      }).catch(error => {xhrErrors.push(error); this.listeners.get('error')();});
    }
  }
  const c = vm.createContext({publicNewHireIntakeId: server.request.data.intakeId, publicNewHireAccessToken: server.request.data.token,
    window: {}, currentUser: null, auth: {currentUser: null}, employeeCenterAuthGeneration: 0, document: {getElementById: id => nodes.get(id)}, XMLHttpRequest: MemoryXHR,
    createSensitiveDocumentJourney, createSensitiveUploadBatchRecovery, createSensitiveApprovalRecovery, createSensitiveApprovalRecoverySdkPort,
    PAL_SENSITIVE_APPROVAL_RECOVERY_ENABLED: false, PAL_IS_STAGING: true, currentProject: null, sensitiveApprovalRecoveryContextGeneration: 0,
    linkedHistoryApp: {options: {projectId: 'pal-safety-hub-staging'}},
    linkedHistoryGetFunctions: () => assert.fail('Inactive recovery must not construct Functions'),
    linkedHistoryCallable: () => assert.fail('Inactive recovery must not construct an inspection callable'),
    setTimeout: (callback, ms) => {const id = ++timerId; if (ms === 600 || ms === 1600) {delays.push(ms); queueMicrotask(callback);} else {assert.equal(ms, 15000); timers.set(id, callback);} return id;},
    clearTimeout: id => timers.delete(id),
    createPublicIntakeUploadV2Callable: async data => {calls.push({kind: 'grant', data}); return {data: await server.routes.createPublicIntakeUploadV2({data})};},
    finalizePublicIntakeUploadV2Callable: async data => {
      calls.push({kind: 'finalize', data}); const result = await server.routes.finalizePublicIntakeUploadV2({data}); replies.push(result);
      if (replies.length === 1) {firstCommitSnapshot = state(); if (loseFirstAck) throw Object.assign(Error('Synthetic first acknowledgement lost'), {code: 'functions/unavailable'});}
      return {data: result};
    }});
  c.auth.app = c.linkedHistoryApp;
  vm.runInContext(uploadSource + mountSource + '\nglobalThis.runBatch = (...args) => sensitiveUploadBatchRecovery.run(...args);', c, {timeout: 1000});
  return {server, c, bytes, calls, replies, xhrSends, xhrErrors, clears, firstFile, otherFile, firstId, otherId, nodes, delays, timers, fileReads, state,
    firstCommitSnapshot: () => firstCommitSnapshot,
    async run() {try {return await c.runBatch([[firstId, 'Driver License / Photo ID']], 'Synthetic notes');}
      catch (error) {if (xhrErrors.length) throw new AggregateError(xhrErrors, 'Synthetic XHR port failed'); throw error;}}};
}
async function verifyJourney(loseFirstAck) {
  const f = browserFixture({loseFirstAck}), receipts = await f.run();
  assert.equal(receipts.length, 1); const receipt = receipts[0];
  assert.equal(receipt, f.replies.at(-1), 'browser uses actual host receipt, not fabricated success');
  assert.equal(receipt.status, 'quarantined'); assert.equal(receipt.totalCount, 1);
  assert.equal(receipt.record.securityStatus, 'quarantined'); assert.equal(receipt.record.malwareScanStatus, 'pending'); assert.equal(receipt.record.downloadable, false);
  const counts = f.server.counts(); assert.equal(counts.uploadSessions, 1); assert.equal(counts.puts, 1); assert.equal(counts.recordedUploads, 1);
  assert.equal(counts.copies, 1); assert.equal(counts.deleteAttempts, 0); assert.equal(counts.signedDownloads, 0);
  assert.equal(f.calls.filter(x => x.kind === 'grant').length, 1); assert.equal(f.xhrSends.length, 1); assert.equal(f.xhrSends[0].file, f.firstFile);
  assert.equal(f.xhrSends[0].contentType, 'application/pdf'); assert.equal(f.fileReads.get(f.firstFile.name), 1); assert.equal(f.fileReads.has(f.otherFile.name), false);
  const vault = f.server.rows.get('sensitiveIntakeVaults/intake-1'); assert.equal(vault.payrollIdFiles.length, 1);
  assert.equal(vault.payrollIdFiles[0].path, receipt.record.path); assert.equal(vault.payrollIdFiles[0].scanQueueState, 'queued');
  assert.equal(vault.payrollIdFiles[0].downloadable, false); assert.equal(vault.payrollIdFiles[0].malwareScanStatus, 'pending');
  const grants = [...f.server.rows].filter(([key]) => key.startsWith('publicIntakeUploadAuthorizations/'));
  assert.equal(grants.length, 1); assert.equal(grants[0][1].state, 'scan-queued');
  assert.equal(f.server.rows.get('newHireIntakes/intake-1').payrollIdUploadCount, 1);
  assert.equal(Object.hasOwn(f.server.rows.get('newHireIntakes/intake-1'), 'payrollIdFiles'), false);
  assert.equal(f.server.objectEntries().length, 2); for (const object of f.server.objectEntries()) assert.ok(object.bytes.equals(f.bytes));
  assert.deepEqual(f.clears, [{id: f.firstId, file: f.firstFile}]); assert.equal(f.nodes.get(f.firstId).files.length, 0);
  assert.equal(f.nodes.get(f.otherId).files[0], f.otherFile, 'unselected batch input must remain untouched');
  assert.match(f.nodes.get('public-payroll-id-journey').textContent, /safe holding.*malware check is pending/);
  assert.equal(f.xhrErrors.length, 0); assert.equal(f.timers.size, 0);
  assert.equal(f.server.calls.some(([kind]) => ['sdk', 'https', 'timer'].includes(kind)), false);
  const finalizations = f.calls.filter(x => x.kind === 'finalize'); assert.equal(finalizations.length, loseFirstAck ? 2 : 1);
  if (loseFirstAck) {
    assert.equal(receipt.replayed, true); assert.equal(receipt.scanQueueStatus, 'check-current-status');
    assert.equal(finalizations[0].data, finalizations[1].data); assert.equal(Object.isFrozen(finalizations[0].data), true);
    assert.equal(f.state(), f.firstCommitSnapshot(), 'canonical replay adds no grant, PUT, record, queue or object mutation');
    assert.deepEqual(f.delays, [600]);
  } else {assert.equal(receipt.replayed, undefined); assert.deepEqual(f.delays, []);}
  const after = f.state(); assert.equal((await f.run()).length, 0, 'retired exact selection cannot be uploaded again');
  assert.equal(f.state(), after); assert.equal(f.calls.filter(x => x.kind === 'grant').length, 1); assert.equal(f.xhrSends.length, 1);
}
test('actual browser upload XHR and batch recovery compose with host issuer and finalizer', () => verifyJourney(false));
test('lost first host finalizer acknowledgement replays canonical receipt without a second upload', () => verifyJourney(true));
