import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as crypto from 'node:crypto';
import {buildMinimizedPublicIntakeSource} from '../tools/package6-public-intake-view-source.mjs';
import {buildMinimizedPublicIntakeUpdateSource} from '../tools/package6-public-intake-update-source.mjs';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const source = section('  function beginPublicIntakeRead()', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15')
  + section('  async function savePublicIntakeAction(', '  function openPublicNewHireOrientationForm()')
  + section('  function getNewHirePacketChecklist(', '  function packetStatusHTML(')
  + section('  function publicNewHireRequiredMessage(', '  async function savePublicNewHireBasicInfoQuiet()')
  + section('  async function finalSubmitPublicNewHirePacket()', '  // NEW_HIRE_INTAKE_PHASE2_REVIEW_UPLOAD_2026_05_12');
function factory(bundle, name) {
  const module = {exports: {}};
  new Function('require', 'module', 'exports', bundle.source)(key => {assert.equal(key, 'node:crypto'); return crypto;}, module, module.exports);
  return module.exports[name];
}
const makeReader = factory(buildMinimizedPublicIntakeSource(), 'createMinimizedPublicIntakeCandidate');
const makeWriter = factory(buildMinimizedPublicIntakeUpdateSource(), 'createMinimizedPublicIntakeUpdateCandidate');
function fixture() {
  const messages = [], errors = [], nodes = new Map(), mutations = [], reads = [], writes = [], responses = [], preflightResponses = [];
  let mode = 'enabled', afterCommit, privateReads = 0;
  const row = {name: 'Synthetic', orientationForm: {completed: true}, drugConsentForm: {completed: true}, safetyAgreementForm: {completed: true},
    w4Completed: true, certUploadsCompleted: true, payrollIdUploadsCompleted: true, payrollIdUploadCount: 1,
    publicAccess: {tokenHash: crypto.createHash('sha256').update('capability-a').digest('hex'), expiresAt: {toMillis: () => Date.now() + 60000, toDate: () => new Date(Date.now() + 60000)}}};
  for (const key of ['w4Form', 'payrollIdFiles']) Object.defineProperty(row, key, {enumerable: true, get() {privateReads++; throw Error('PRIVATE data read');}});
  class HttpsError extends Error {constructor(code, message) {super(message); this.code = code;}}
  const shared = {HttpsError, readProjectId: () => 'pal-safety-hub-staging', readActivationMode: () => mode};
  const reader = makeReader({...shared, readIntake: async id => {assert.equal(id, 'intake-a'); reads.push(id); return {exists: true, data: () => row};}});
  const writer = makeWriter({...shared, FieldValue: {serverTimestamp: () => 'synthetic-time', delete: () => 'synthetic-delete'},
    db: {collection: name => ({doc: id => ({path: name + '/' + id})}), runTransaction: async callback => {
      const pending = [], result = await callback({get: async ref => {assert.equal(ref.path, 'newHireIntakes/intake-a'); return {exists: true, data: () => row};},
        set: () => assert.fail('submit must not write private data'), update: (ref, value) => pending.push({ref, value})});
      for (const mutation of pending) {assert.equal(mutation.ref.path, 'newHireIntakes/intake-a'); mutations.push(mutation);
        for (const [key, value] of Object.entries(mutation.value)) {if (key === 'publicAccess.revokedAt') row.publicAccess.revokedAt = value; else row[key] = value;}}
      afterCommit?.(); return result;
    }}});
  const node = id => {if (!nodes.has(id)) nodes.set(id, {value: 'Synthetic', innerHTML: '', textContent: '', disabled: false, style: {}}); return nodes.get(id);};
  const c = vm.createContext({publicIntakeUploadInProgress:false, auth:{currentUser:null}, currentUser:null, publicNewHireIntakeId: 'intake-a', publicNewHireAccessToken: 'capability-a', employeeCenterAuthGeneration: 0,
    publicIntakeReadGeneration: 0, currentPublicNewHireIntake: {id: 'intake-a', name: 'BEFORE'}, publicNewHireWizardStep: 5,
    getPublicIntakeV2Callable: async data => {const result = await reader.getPublicIntakeV2({data}); preflightResponses.push(result); return {data: result};},
    updatePublicIntakeV2Callable: async data => {writes.push(data); const result = await writer.updatePublicIntakeV2({data}); responses.push(result); return {data: result};},
    document: {getElementById: node}, requireCloudConnection: () => true, isPublicNewHireDemoMode: () => false,
    setPublicNewHireWizardAlert: value => messages.push(value), updatePublicPacketChecklist() {},
    toast: value => messages.push(value), esc: x => String(x), console: {error: (...args) => errors.push(args)}});
  vm.runInContext(source, c, {timeout: 1000});
  return {c, row, messages, errors, reads, writes, mutations, responses, preflightResponses, node, privateReads: () => privateReads,
    mode: value => {mode = value;}, afterCommit: fn => {afterCommit = fn;},
    switch() {c.publicNewHireIntakeId = 'intake-b'; c.publicNewHireAccessToken = 'capability-b'; c.currentPublicNewHireIntake = {id: 'intake-b'};}};
}
test('actual minimized reader and writer acknowledge submit to the actual final-submit caller', async () => {
  const f = fixture(); await f.c.finalSubmitPublicNewHirePacket();
  assert.equal(f.row.packetSubmitted, true); assert.equal(f.row.publicAccess.revokedAt, 'synthetic-time');
  assert.deepEqual(f.responses, [{submitted: true}]); assert.equal(f.mutations.length, 1); assert.equal(f.reads.length, 1); assert.equal(f.writes.length, 1);
  assert.ok(f.messages.includes('Packet submitted to PAL office for review.'));
  assert.match(f.node('public-intake-status-card').innerHTML, /Packet Submitted to PAL/);
  assert.equal(f.node('public-intake-form-card').style.display, 'none'); assert.equal(f.errors.length, 0); assert.equal(f.privateReads(), 0);
  assert.equal(f.c.currentPublicNewHireIntake, f.preflightResponses[0].intake, 'ack must not fabricate a new intake snapshot');
  assert.equal(Object.hasOwn(f.c.currentPublicNewHireIntake, 'packetSubmitted'), false);
});

test('submit accepts only the actual exact true acknowledgement without adopting an invented intake', async () => {
  let getterReads = 0; const getter = {}; Object.defineProperty(getter, 'submitted', {enumerable: true, get() {getterReads++; return true;}});
  for (const data of [undefined, null, false, true, {}, [], {submitted: false}, {submitted: 1}, {submitted: 'true'},
    {intake: {id: 'intake-a'}}, {submitted: true, intake: {id: 'intake-a'}}, Object.assign([1], {submitted: true}), getter]) {
    const f = fixture(), current = f.c.currentPublicNewHireIntake; let calls = 0;
    f.c.updatePublicIntakeV2Callable = async () => {calls++; return {data};};
    await assert.rejects(f.c.savePublicIntakeAction('submit', {}), /not confirmed/);
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(calls, 1); assert.equal(f.reads.length, 0);
  }
  assert.equal(getterReads, 0);
  const f = fixture(), current = f.c.currentPublicNewHireIntake, ack = {submitted: true};
  f.c.updatePublicIntakeV2Callable = async () => ({data: ack}); assert.equal(await f.c.savePublicIntakeAction('submit', {}), ack);
  assert.equal(f.c.currentPublicNewHireIntake, current);
});

test('actual successful submit commit with stale context stays unconfirmed without rollback or a second write', async () => {
  for (const change of [f => f.switch(), f => {f.c.employeeCenterAuthGeneration++;}, f => {f.c.beginPublicIntakeRead();}]) {
    const f = fixture(); f.afterCommit(() => change(f)); await f.c.finalSubmitPublicNewHirePacket();
    assert.equal(f.row.packetSubmitted, true); assert.equal(f.mutations.length, 1); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 1);
    assert.deepEqual(f.responses, [{submitted: true}]); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
    assert.deepEqual(f.messages, []); assert.equal(f.node('public-intake-status-card').innerHTML, ''); assert.equal(f.privateReads(), 0);
  }
});

test('actual server capability and incomplete-checklist denials cannot produce submit acknowledgement', async () => {
  for (const change of [f => {f.row.publicAccess.revokedAt = true;}, f => {f.row.publicAccess.expiresAt.toMillis = () => 1;},
    f => f.mode('disabled'), f => {f.row.orientationForm.completed = false;}]) {
    const f = fixture(); change(f); await f.c.finalSubmitPublicNewHirePacket();
    assert.equal(f.mutations.length, 0); assert.equal(f.responses.length, 0); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
    assert.equal(f.node('public-intake-status-card').innerHTML, ''); assert.equal(f.privateReads(), 0);
  }
});

test('non-submit saves retain the matching-intake contract and cannot treat submit acknowledgement as a form receipt', async () => {
  const f = fixture(), current = f.c.currentPublicNewHireIntake;
  f.c.updatePublicIntakeV2Callable = async () => ({data: {submitted: true}});
  await assert.rejects(f.c.savePublicIntakeAction('w4', {}), /not confirmed/); assert.equal(f.c.currentPublicNewHireIntake, current);
  f.c.updatePublicIntakeV2Callable = async () => ({data: {intake: {id: 'intake-b'}}});
  await assert.rejects(f.c.savePublicIntakeAction('basic', {}), /not confirmed/); assert.equal(f.c.currentPublicNewHireIntake, current);
});

test('actual final caller rejects malformed submit acknowledgement despite a successful preflight', async () => {
  for (const data of [{submitted: false}, {submitted: true, intake: {id: 'intake-a'}}, {intake: {id: 'intake-a'}}]) {
    const f = fixture(); let calls = 0; f.c.updatePublicIntakeV2Callable = async () => {calls++; return {data};};
    await f.c.finalSubmitPublicNewHirePacket(); assert.equal(calls, 1); assert.equal(f.reads.length, 1);
    assert.equal(f.messages.some(x => x.includes('Packet submitted')), false); assert.match(f.messages.at(-1), /not confirmed/);
    assert.equal(f.node('public-intake-status-card').innerHTML, '');
  }
});
