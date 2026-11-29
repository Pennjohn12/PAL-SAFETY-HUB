import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as crypto from 'node:crypto';
import {buildMinimizedPublicIntakeSource} from '../tools/package6-public-intake-view-source.mjs';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {
  assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length);
  assert.ok(b > a); return page.slice(a, b);
}
const helper = page.includes('  function recordedPayrollUploadCount(')
  ? section('  function recordedPayrollUploadCount(', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15') : '';
const loader = section('  async function loadPublicNewHireIntake()', '  async function savePublicIntakeAction(');
function fixture(intake) {
  intake.id = 'synthetic-intake';
  const nodes = new Map(['public-intake-status-card', 'public-intake-form-card', 'public-payroll-id-status'].map(id => [id, {textContent: '', innerHTML: '', style: {}}]));
  const calls = [], errors = [];
  const c = vm.createContext({publicNewHireIntakeId: 'synthetic-intake', publicNewHireAccessToken: 'synthetic-capability',
    publicNewHireIntakeLoaded: false, currentPublicNewHireIntake: null, publicNewHireWizardStep: 0,
    publicIntakeReadGeneration: 0, employeeCenterAuthGeneration: 0,
    getPublicIntakeV2Callable: async body => {calls.push(body); return {data: {intake}};},
    document: {getElementById: id => nodes.get(id)}, isArchivedRecord: () => false,
    esc: value => String(value ?? ''), newHireStatusClass: () => '',
    updatePublicPacketChecklist() {}, showPublicNewHireWizardStep() {}, console: {error: (...args) => errors.push(args)}});
  vm.runInContext(helper + loader, c, {timeout: 1000});
  return {c, nodes, calls, errors};
}
test('reopened actual intake loader shows the existing protected upload count without needing private file rows', async () => {
  const f = fixture({payrollIdUploadCount: 2, payrollIdUploadsCompleted: true});
  await f.c.loadPublicNewHireIntake();
  assert.match(f.nodes.get('public-payroll-id-status').textContent, /2 file\(s\)/);
  assert.equal(f.calls.length, 1); assert.equal(f.errors.length, 0);
});
test('public summary never reads legacy sensitive rows or claims scan, approval, or download success', async () => {
  const intake = {payrollIdUploadCount: 3};
  Object.defineProperty(intake, 'payrollIdFiles', {get() {throw Error('PRIVATE file rows must not be read');}});
  const f = fixture(intake); await f.c.loadPublicNewHireIntake();
  const message = f.nodes.get('public-payroll-id-status').textContent;
  assert.match(message, /3 file\(s\) recorded; protected review required/);
  assert.doesNotMatch(message, /verified clean|approved|download available|PRIVATE/i);
  assert.equal(f.errors.length, 0); assert.equal(f.c.currentPublicNewHireIntake, intake);
});

test('invalid or absent count cannot be replaced by a private or legacy file-array length', async () => {
  for (const count of [undefined, null, -1, 0.5, '2', NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    const intake = {payrollIdUploadCount: count, payrollIdFiles: [{name: 'PRIVATE'}]};
    const f = fixture(intake); await f.c.loadPublicNewHireIntake();
    assert.equal(f.c.recordedPayrollUploadCount(intake), 0);
    assert.equal(f.nodes.get('public-payroll-id-status').textContent, 'Payroll / ID Uploads: Pending');
    assert.equal(f.errors.length, 0);
  }
});

test('Office completion and workforce summaries use the same minimized count while preserving completion flags', () => {
  const c = vm.createContext({allEmployees: [], allNewHireIntakes: [], esc: value => String(value ?? '')});
  vm.runInContext(helper + section('  function getNewHireCompletion(', '  function renderNewHireCompletion(')
    + section('  function buildWorkforceRows()', '  function renderWorkforceStatusDashboardEnhanced('), c, {timeout: 1000});
  const intake = {id: 'synthetic', payrollIdUploadCount: 2};
  Object.defineProperty(intake, 'payrollIdFiles', {get() {throw Error('PRIVATE file rows must not be read');}});
  assert.equal(c.getNewHireCompletion(intake).checks.find(row => row.key === 'payroll').done, true);
  c.allNewHireIntakes = [intake];
  assert.match(c.buildWorkforceRows().missing[0].detail, /Payroll\/ID files: 2\./);
  assert.equal(c.getNewHireCompletion({payrollIdUploadsCompleted: true}).checks.find(row => row.key === 'payroll').done, true);
  assert.equal(c.getNewHireCompletion({existingEmployeePayrollDocsOnFile: true}).checks.find(row => row.key === 'payroll').done, true);
  assert.equal(c.getNewHireCompletion({payrollIdFiles: [{}]}).checks.find(row => row.key === 'payroll').done, false);
});

test('all affected app summary surfaces remove legacy array counts without changing protected routes or the legacy warning', () => {
  assert.doesNotMatch(page, /\(x\.payrollIdFiles \|\| \[\]\)\.length/);
  for (const [start, end] of [
    ['  async function loadPublicNewHireIntake()', '  async function savePublicIntakeAction('],
    ['  function getNewHireCompletion(', '  function renderNewHireCompletion('],
    ['  function renderNewHireIntakes()', '  function newHireFullPacketHTML('],
    ['  function newHireFullPacketHTML(', '  function openNewHireReview('],
    ['  function openNewHireReview(', '  function sensitiveVaultPurpose('],
    ['  function buildWorkforceAttentionRows(', '  function renderWorkforceAttention('],
    ['  function buildWorkforceRows()', '  function renderWorkforceStatusDashboardEnhanced(']
  ]) assert.match(section(start, end), /recordedPayrollUploadCount\(x\)/);
  assert.match(page, /Array\.isArray\(x\.payrollIdFiles\) && x\.payrollIdFiles\.length/);
  assert.match(page, /Legacy payroll\/ID entries are unscanned and cannot use the protected release path/);
  assert.match(page, /requestSensitiveIntakeDownloadV1Callable\(\{ intakeId: selection\.intakeId, path: selection\.path, purpose \}\)/);
});

test('actual minimized server reply composes with current public loader without private fields or response overlay', async () => {
  const source = buildMinimizedPublicIntakeSource().source, module = {exports: {}};
  new Function('require', 'module', 'exports', source)(name => {assert.equal(name, 'node:crypto'); return crypto;}, module, module.exports);
  class HttpsError extends Error {constructor(code, message) {super(message); this.code = code;}}
  let reads = 0, privateReads = 0;
  const row = {name: 'Synthetic server record', payrollIdUploadCount: 2, payrollIdUploadsCompleted: true,
    publicAccess: {tokenHash: crypto.createHash('sha256').update('synthetic-capability').digest('hex'),
      expiresAt: {toMillis: () => Date.now() + 60000, toDate: () => new Date(Date.now() + 60000)}}};
  for (const key of ['w4Form', 'payrollIdFiles']) Object.defineProperty(row, key, {get() {privateReads++; throw Error('PRIVATE getter must not run');}});
  const server = module.exports.createMinimizedPublicIntakeCandidate({HttpsError,
    readIntake: async id => {reads++; assert.equal(id, 'synthetic-intake'); return {exists: true, data: () => row};},
    readProjectId: () => 'pal-safety-hub-staging', readActivationMode: () => 'enabled'});
  const f = fixture({});
  f.c.getPublicIntakeV2Callable = async data => ({data: await server.getPublicIntakeV2({data})});
  await f.c.loadPublicNewHireIntake();
  assert.equal(reads, 1); assert.equal(privateReads, 0); assert.equal(f.errors.length, 0);
  assert.equal(f.c.currentPublicNewHireIntake.id, 'synthetic-intake');
  assert.equal(f.c.currentPublicNewHireIntake.payrollIdUploadCount, 2);
  assert.equal(Object.hasOwn(f.c.currentPublicNewHireIntake, 'w4Form'), false);
  assert.equal(Object.hasOwn(f.c.currentPublicNewHireIntake, 'payrollIdFiles'), false);
  assert.match(f.nodes.get('public-payroll-id-status').textContent, /2 file\(s\) recorded; protected review required/);
});

function packetRenderer() {
  const c=vm.createContext({currentPublicNewHireIntake:null,esc:value=>String(value??'').replace(/[&<>"']/g,'_')});
  vm.runInContext(helper+section('  function getNewHirePacketChecklist(', '  function packetStatusHTML(')
    +section('  function newHireFullPacketHTML(', '  function currentReviewIntake('),c,{timeout:1000});
  return intake=>c.newHireFullPacketHTML(intake);
}

test('actual ordinary full-packet renderer never reads private W4 or payroll fields',()=>{
  const render=packetRenderer(),intake={name:'Synthetic Ordinary Employee',w4Completed:true,payrollIdUploadCount:2};let reads=0;
  for(const key of ['w4Form','payrollIdFiles'])Object.defineProperty(intake,key,{get(){reads++;throw Error('PRIVATE legacy getter');}});
  const html=render(intake);assert.equal(reads,0);assert.match(html,/<td>Federal W-4<\/td><td>Complete<\/td><td><\/td>/);
  assert.match(html,/2 file\(s\)/);assert.match(html,/intentionally excluded/);
});

test('legacy W4 canaries are omitted and cannot imply ordinary completion',()=>{
  const render=packetRenderer(),html=render({name:'Synthetic Ordinary Employee',w4Completed:false,
    w4Form:{firstName:'PRIVATE_FIRST',lastName:'PRIVATE_LAST',filingStatus:'PRIVATE_FILING',signature:'PRIVATE_SIGNATURE',dateSigned:'PRIVATE_DATE',savedAt:'PRIVATE_SAVED',ssn:'PRIVATE_SSN'},
    payrollIdFiles:[{name:'PRIVATE_PAYROLL',url:'https://example.invalid/PRIVATE_PAYROLL'}]});
  assert.doesNotMatch(html,/PRIVATE_/);assert.match(html,/<td>Federal W-4<\/td><td>Pending<\/td><td><\/td>/);
});

test('ordinary full-packet employee forms and certification output are preserved without W4 contents',()=>{
  const render=packetRenderer(),html=render({name:'Synthetic Ordinary Employee',projectName:'Synthetic Project',phone:'Synthetic Phone',
    orientationForm:{completed:true,signature:'Orientation Signer',dateSigned:'2026-11-01'},
    drugConsentForm:{completed:true,signature:'Consent Signer',dateSigned:'2026-11-02'},
    safetyAgreementForm:{completed:true,signature:'Safety Signer',dateSigned:'2026-11-03'},w4Completed:true,
    certFiles:[{type:'Lift Certification',name:'Synthetic Certificate',url:'https://example.invalid/certificate',uploadedAt:'2026-11-04'}],
    payrollIdUploadCount:1,packetSubmitted:true,packetSubmittedAt:'2026-11-05'});
  for(const text of ['Synthetic Ordinary Employee','Synthetic Project','Synthetic Phone','Orientation Signer','Consent Signer','Safety Signer',
    '2026-11-01','2026-11-02','2026-11-03','Lift Certification','Synthetic Certificate','2026-11-04','2026-11-05'])assert.ok(html.includes(text),text);
  assert.match(html,/<td>Federal W-4<\/td><td>Complete<\/td>/);assert.doesNotMatch(html,/W-4 Employee|W-4 Filing Status|W-4 Signature/);
  assert.equal(render(null),'');
});

test('ordinary packet certificate metadata never reads a legacy URL getter',()=>{
 const certificate={type:'Synthetic Lift',name:'Metadata Only',uploadedAt:'2026-11-16'};let reads=0;
 Object.defineProperty(certificate,'url',{get(){reads++;throw Error('PRIVATE certificate URL');}});
 const html=packetRenderer()({name:'Synthetic Employee',certFiles:[certificate]});
 assert.equal(reads,0);for(const value of ['Synthetic Lift','Metadata Only','2026-11-16'])assert.ok(html.includes(value));
 assert.doesNotMatch(html,/<a\s|href=/i);
});

for(const malwareScanStatus of ['pending','clean'])test('ordinary packet omits '+malwareScanStatus+' legacy certificate URL while retaining metadata',()=>{
 const html=packetRenderer()({name:'Synthetic Employee',certFiles:[{type:'Lift',name:'Synthetic Certificate',uploadedAt:'2026-11-16',
   malwareScanStatus,url:'https://example.invalid/PRIVATE_LEGACY_TOKEN'}]});
 assert.doesNotMatch(html,/PRIVATE_LEGACY_TOKEN|<a\s|href=/i);assert.match(html,/Synthetic Certificate/);assert.match(html,/2026-11-16/);
});
