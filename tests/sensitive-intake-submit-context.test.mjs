import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const source = section('  function beginPublicIntakeRead()', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15')
  + section('  async function savePublicIntakeAction(', '  function openPublicNewHireOrientationForm()')
  + section('  async function refreshCurrentPublicIntakeQuiet()', '  // NEW_HIRE_INTAKE_PHASE2_REVIEW_UPLOAD_2026_05_12');
const flush = () => new Promise(resolve => setImmediate(resolve));
function fixture() {
  const reads = [], writes = [], messages = [], errors = [], checklists = [], nodes = new Map();
  const node = id => {if (!nodes.has(id)) {const classes = new Set(); nodes.set(id, {value: 'Synthetic', textContent: '', innerHTML: '', disabled: false, style: {}, classList: {add: x => classes.add(x), contains: x => classes.has(x)}});} return nodes.get(id);};
  const c = vm.createContext({publicIntakeUploadInProgress:false, auth:{currentUser:null}, publicNewHireIntakeId: 'intake-a', publicNewHireAccessToken: 'capability-a', employeeCenterAuthGeneration: 0,
    publicIntakeReadGeneration: 0, currentPublicNewHireIntake: {id: 'intake-a', name: 'BEFORE'}, currentUser: null, currentNewHireW4Context: null, allNewHireIntakes: [], splitEmployeeName: () => ({firstName: 'Synthetic', lastName: 'Person'}),
    document: {getElementById: node}, getPublicIntakeV2Callable: body => new Promise((resolve, reject) => reads.push({body, resolve, reject})),
    updatePublicIntakeV2Callable: body => new Promise((resolve, reject) => writes.push({body, resolve, reject})),
    isPublicNewHireDemoMode: () => false, setPublicNewHireWizardAlert: value => messages.push(value), requireCloudConnection: () => true,
    getNewHirePacketChecklist: () => ({w4: true}), publicNewHireRequiredMessage: () => '', updatePublicPacketChecklist: row => checklists.push(row),
    toast: value => messages.push(value), console: {error: (...args) => errors.push(args), warn: (...args) => errors.push(args)}, esc: x => String(x)});
  vm.runInContext(source, c, {timeout: 1000});
  return {c, reads, writes, messages, errors, checklists, node,
    switch() {c.publicNewHireIntakeId = 'intake-b'; c.publicNewHireAccessToken = 'capability-b'; c.currentPublicNewHireIntake = {id: 'intake-b', name: 'CURRENT'};}};
}
const reply = (id = 'intake-a') => ({data: {intake: {id, w4Completed: true}}});
test('actual final submission never retargets to another intake after its initial refresh', async () => {
  const f = fixture(), pending = f.c.finalSubmitPublicNewHirePacket(); assert.equal(f.reads.length, 1);
  f.switch(); const current = f.c.currentPublicNewHireIntake;
  f.reads[0].resolve(reply()); await flush();
  const dispatched = f.writes.length; if (dispatched) f.writes[0].resolve({data: {submitted: true}});
  await pending; assert.equal(dispatched, 0, 'must not submit the newly selected intake');
  assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
});

test('lost capability Auth change and A-B-A reads prevent submit dispatch after preflight', async () => {
  for (const change of [f => {f.c.publicNewHireAccessToken = '';}, f => {f.c.employeeCenterAuthGeneration += 2;},
    f => {f.switch(); f.c.beginPublicIntakeRead(); f.c.publicNewHireIntakeId = 'intake-a'; f.c.publicNewHireAccessToken = 'capability-a'; f.c.beginPublicIntakeRead();}]) {
    const f = fixture(), pending = f.c.finalSubmitPublicNewHirePacket(); change(f); const current = f.c.currentPublicNewHireIntake;
    f.reads[0].resolve(reply()); await pending;
    assert.equal(f.writes.length, 0); assert.equal(f.reads.length, 1); assert.equal(f.c.currentPublicNewHireIntake, current);
    assert.equal(f.checklists.length, 0); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
  }
});

test('wrong missing failed or rejected preflight never falls back to cached completion', async () => {
  for (const response of [undefined, {data: {}}, reply('intake-b'), new Error('PRIVATE capability-a provider details')]) {
    const f = fixture(), current = f.c.currentPublicNewHireIntake, pending = f.c.finalSubmitPublicNewHirePacket();
    response instanceof Error ? f.reads[0].reject(response) : f.reads[0].resolve(response); await pending;
    assert.equal(f.writes.length, 0); assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.checklists.length, 0);
    assert.match(f.messages.at(-1), /not confirmed/); assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|capability-a/);
    assert.equal(f.node('public-final-submit-btn').disabled, false);
  }
});

test('current valid submit keeps one read one write and existing submitted UI', async () => {
  const f = fixture(), pending = f.c.finalSubmitPublicNewHirePacket(); f.reads[0].resolve(reply()); await flush();
  assert.equal(f.writes.length, 1); assert.equal(f.writes[0].body.intakeId, 'intake-a'); assert.equal(f.writes[0].body.token, 'capability-a');
  assert.equal(f.writes[0].body.action, 'submit'); const result = {data: {submitted: true}}; const snapshot = f.c.currentPublicNewHireIntake;
  f.writes[0].resolve(result); await pending;
  assert.equal(f.reads.length, 1); assert.equal(f.writes.length, 1); assert.equal(f.checklists.length, 1);
  assert.equal(f.c.currentPublicNewHireIntake, snapshot); assert.equal(f.errors.length, 0);
  assert.match(f.node('public-intake-status-card').innerHTML, /Packet Submitted to PAL/);
  assert.equal(f.node('public-intake-form-card').style.display, 'none'); assert.ok(f.messages.includes('Packet submitted to PAL office for review.'));
});

test('missing required completion stops after the same single confirmed read', async () => {
  const f = fixture(); f.c.publicNewHireRequiredMessage = () => 'Finish the missing form.';
  const pending = f.c.finalSubmitPublicNewHirePacket(); f.reads[0].resolve(reply()); await pending;
  assert.equal(f.writes.length, 0); assert.equal(f.reads.length, 1); assert.ok(f.messages.includes('Finish the missing form.'));
  assert.equal(f.node('public-final-submit-btn').disabled, false); assert.equal(f.errors.length, 0);
});

test('new intake or newer request during submit cannot produce old success UI or rollback claim', async () => {
  for (const change of [f => f.switch(), f => {f.c.beginPublicIntakeRead();}]) for (const failure of [false, true]) {
    const f = fixture(), pending = f.c.finalSubmitPublicNewHirePacket(); f.reads[0].resolve(reply()); await flush();
    change(f); const current = f.c.currentPublicNewHireIntake;
    failure ? f.writes[0].reject(Error('PRIVATE capability-a')) : f.writes[0].resolve({data: {submitted: true}}); await pending;
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 1);
    assert.equal(f.messages.some(x => x.includes('Packet submitted')), false); assert.deepEqual(f.messages, []);
    assert.equal(f.node('public-intake-status-card').innerHTML, ''); assert.notEqual(f.node('public-intake-form-card').style.display, 'none');
    assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|capability-a/);
  }
});

test('actual W4 caller reports uncertainty without logging private errors or closing entered form', async () => {
  const f = fixture(); Object.assign(f.c, {currentNewHireW4Id: 'intake-a', publicPayrollDocumentsBypassed: () => false,
    closeModal: () => assert.fail('must preserve form'), loadPublicNewHireIntake: () => assert.fail('no automatic read')});
  vm.runInContext(section('  function openNewHireW4Form(', '  function getCurrentNewHireW4FormData()') + section('  async function saveNewHireW4Form()', '  function normalizedEmployeePhone'), f.c, {timeout: 1000});
  f.c.openNewHireW4Form('intake-a');
  for (const suffix of ['first-name','last-name','address','city','state','zip','ssn','filing-status','signature']) f.node('nh-w4-' + suffix).value = suffix === 'ssn' ? '000-00-0000' : 'Synthetic';
  const pending = f.c.saveNewHireW4Form(); assert.equal(f.writes.length, 1); f.writes[0].reject(Error('PRIVATE capability-a 000-00-0000'));
  await pending; assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 0);
  assert.match(f.messages.at(-1), /not confirmed/); assert.match(f.messages.at(-1), /form remains open/);
  assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|capability-a|000-00-0000/); assert.equal(f.node('save-newhire-w4-btn').disabled, false);
});

test('final submit rechecks context after a valid helper returns before publishing success', async () => {
  const f = fixture(), original = f.c.savePublicIntakeAction;
  f.c.savePublicIntakeAction = async (...args) => {const result = await original(...args); f.switch(); return result;};
  const pending = f.c.finalSubmitPublicNewHirePacket(); f.reads[0].resolve(reply()); await flush();
  f.writes[0].resolve({data: {submitted: true}}); await pending;
  assert.equal(f.c.currentPublicNewHireIntake.id, 'intake-b'); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
  assert.equal(f.node('public-intake-status-card').innerHTML, ''); assert.deepEqual(f.messages, []);
  assert.equal(f.reads.length, 1); assert.equal(f.writes.length, 1);
});
