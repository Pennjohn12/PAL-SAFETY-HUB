import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as crypto from 'node:crypto';
import {buildMinimizedPublicIntakeSource} from '../tools/package6-public-intake-view-source.mjs';
const bundle = buildMinimizedPublicIntakeSource();
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const helper = section('  function recordedPayrollUploadCount(', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15');
const browserSource = helper + section('  async function loadPublicNewHireIntake()', '  async function savePublicIntakeAction(')
  + section('  function getNewHirePacketChecklist(', '  function packetStatusHTML(');
function fixture() {
  const token = 'synthetic-public-capability'; let privateReads = 0, ordinaryReads = 0;
  const row = {name: 'Synthetic', payrollIdUploadCount: 2, payrollIdUploadsCompleted: true, w4Completed: true,
    publicAccess: {tokenHash: crypto.createHash('sha256').update(token).digest('hex'), expiresAt: {toMillis: () => Date.now() + 60000, toDate: () => new Date(Date.now() + 60000)}}};
  for (const key of ['w4Form', 'payrollIdFiles']) Object.defineProperty(row, key, {enumerable: true, get() {privateReads++; throw Error('PRIVATE field must not be read');}});
  class HttpsError extends Error {constructor(code, message) {super(message); this.code = code;}}
  const module = {exports: {}};
  new Function('require', 'module', 'exports', bundle.source)(name => {assert.equal(name, 'node:crypto'); return crypto;}, module, module.exports);
  let mode = 'enabled';
  const service = module.exports.createMinimizedPublicIntakeCandidate({readIntake: async id => {assert.equal(id, 'intake-1'); ordinaryReads++; return {exists: true, data: () => row};}, HttpsError,
    readProjectId: () => 'pal-safety-hub-staging', readActivationMode: () => mode});
  const nodes = new Map(['public-intake-status-card', 'public-intake-form-card', 'public-payroll-id-status', 'public-w4-status'].map(id => [id, {textContent: '', innerHTML: '', style: {}}]));
  const responses = [], errors = [], checklists = [];
  const c = vm.createContext({publicNewHireIntakeId: 'intake-1', publicNewHireAccessToken: token, publicIntakeReadGeneration: 0,
    employeeCenterAuthGeneration: 0, publicNewHireIntakeLoaded: false, currentPublicNewHireIntake: null, publicNewHireWizardStep: 0,
    getPublicIntakeV2Callable: async data => {const result = await service.getPublicIntakeV2({data}); responses.push(result); return {data: result};},
    document: {getElementById: id => nodes.get(id)}, isArchivedRecord: () => false, esc: value => String(value ?? ''), newHireStatusClass: () => '',
    updatePublicPacketChecklist: intake => checklists.push(c.getNewHirePacketChecklist(intake)), showPublicNewHireWizardStep() {}, console: {error: (...args) => errors.push(args)}});
  vm.runInContext(browserSource, c, {timeout: 1000});
  return {row, c, nodes, responses, errors, checklists, mode: value => {mode = value;}, reads: () => ordinaryReads, privateReads: () => privateReads};
}
test('actual minimized reader feeds count and W-4 completion to the actual browser loader and packet checklist', async () => {
  const f = fixture(); await f.c.loadPublicNewHireIntake();
  assert.equal(f.nodes.get('public-w4-status').textContent, 'Federal W-4 Form: Completed');
  assert.match(f.nodes.get('public-payroll-id-status').textContent, /2 file\(s\) recorded/);
  assert.equal(f.checklists[0].w4, true); assert.equal(f.checklists[0].payroll, true);
  assert.equal(f.responses.length, 1); assert.equal(f.reads(), 1); assert.equal(f.privateReads(), 0); assert.equal(f.errors.length, 0);
  assert.equal(Object.hasOwn(f.responses[0].intake, 'w4Form'), false); assert.equal(Object.hasOwn(f.responses[0].intake, 'payrollIdFiles'), false);
  assert.equal(bundle.manifest.executionReady, false);
});
test('missing false and invalid W-4 flags stay pending without private form fallback', async () => {
  for (const value of [undefined, false, 'true', 1, {}, null]) {
    const f = fixture(); f.row.w4Completed = value; await f.c.loadPublicNewHireIntake();
    assert.equal(f.nodes.get('public-w4-status').textContent, 'Federal W-4 Form: Pending');
    assert.equal(f.checklists[0].w4, false); assert.equal(f.privateReads(), 0); assert.equal(f.errors.length, 0);
  }
  const f = fixture(); const legacy = {w4Completed: false};
  Object.defineProperty(legacy, 'w4Form', {get() {throw Error('PRIVATE form fallback');}});
  assert.equal(f.c.getNewHirePacketChecklist(legacy).w4, false);
  legacy.existingEmployeePayrollDocsOnFile = true;
  assert.equal(f.c.getNewHirePacketChecklist(legacy).w4, true, 'existing verified-on-file behavior is unchanged');
});

test('actual server capability and disabled-mode denials cannot become completed browser status', async () => {
  for (const change of [f => {f.c.publicNewHireAccessToken = 'wrong';}, f => {f.row.publicAccess.revokedAt = true;},
    f => {f.row.publicAccess.expiresAt.toMillis = () => 1;}, f => {f.row.packetSubmitted = true;}, f => f.mode('disabled')]) {
    const f = fixture(); change(f); await f.c.loadPublicNewHireIntake();
    assert.equal(f.c.currentPublicNewHireIntake, null); assert.equal(f.responses.length, 0);
    assert.equal(f.checklists.length, 0); assert.equal(f.privateReads(), 0);
    assert.equal(f.nodes.get('public-w4-status').textContent, ''); assert.equal(f.nodes.get('public-intake-form-card').style.display, 'none');
    assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|synthetic-public-capability|tokenHash/);
  }
});

test('all completion-only W-4 displays use the explicit minimized flag rather than private form contents', () => {
  assert.doesNotMatch(page, /x\.w4Form\?\.completed/);
  assert.match(section('  async function loadPublicNewHireIntake()', '  async function savePublicIntakeAction('), /x\.w4Completed === true/);
  assert.match(section('  function getNewHirePacketChecklist(', '  function packetStatusHTML('), /x\.w4Completed === true/);
  const review = section('  function openNewHireReview(', '  function sensitiveVaultPurpose(');
  assert.equal((review.match(/x\.w4Completed === true/g) || []).length, 3);
  assert.match(page, /Sensitive payroll and identity files are intentionally excluded from printable\/exported packets/);
});
