import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const source = section('  function beginPublicIntakeRead()', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15')
  + section('  async function savePublicIntakeAction(', '  function openPublicNewHireOrientationForm()')
  + section('  function openNewHireW4Form(', '  function getCurrentNewHireW4FormData()')
  + section('  async function saveNewHireW4Form()', '  function normalizedEmployeePhone');
function fixture() {
  const calls = [], messages = [], errors = [], closed = [], reads = [], nodes = new Map();
  const node = id => {if (!nodes.has(id)) {const classes = new Set(); nodes.set(id, {value: '', disabled: false, textContent: '',
    classList: {add: x => classes.add(x), remove: x => classes.delete(x), contains: x => classes.has(x)}});} return nodes.get(id);};
  const c = vm.createContext({publicNewHireIntakeId: 'intake-a', publicNewHireAccessToken: 'capability-a', employeeCenterAuthGeneration: 0,
    publicIntakeReadGeneration: 0, currentPublicNewHireIntake: {id: 'intake-a', name: 'Synthetic A'}, currentUser: null, auth: {currentUser:null},
    currentNewHireW4Id: null, currentNewHireW4Context: null, allNewHireIntakes: [], document: {getElementById: node},
    splitEmployeeName: name => ({firstName: 'Synthetic', lastName: name}), publicPayrollDocumentsBypassed: () => false, requireCloudConnection: () => true,
    updatePublicIntakeV2Callable: body => new Promise((resolve, reject) => calls.push({body, resolve, reject})),
    toast: value => messages.push(value), console: {error: (...args) => errors.push(args)},
    closeModal: id => {closed.push(id); node(id).classList.remove('open');}, loadPublicNewHireIntake: async () => reads.push('refresh')});
  vm.runInContext(source, c, {timeout: 1000});
  const fill = () => {for (const [id, n] of nodes) if (id.startsWith('nh-w4-')) n.value = id === 'nh-w4-ssn' ? '000-00-0000' : 'Synthetic';};
  const open = () => {c.openNewHireW4Form(c.publicNewHireIntakeId); fill();};
  return {c, calls, messages, errors, closed, reads, node, open, fill,
    switch() {c.publicNewHireIntakeId = 'intake-b'; c.publicNewHireAccessToken = 'capability-b'; c.currentPublicNewHireIntake = {id: 'intake-b', name: 'Synthetic B'};}};
}
const reply = (id = 'intake-a') => ({data: {intake: {id, w4Completed: true}}});
test('W4 opened for A is never dispatched under a newly selected B capability', async () => {
  const f = fixture(); f.open(); f.switch(); const pending = f.c.saveNewHireW4Form();
  const count = f.calls.length; if (count) f.calls[0].resolve(reply('intake-b')); await pending;
  assert.equal(count, 0); assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0);
  assert.equal(f.node('nh-w4-ssn').value, '000-00-0000');
});

test('changed token Auth or closed form is rejected before reading or transmitting entered fields', async () => {
  for (const change of [f => {f.c.publicNewHireAccessToken = 'replacement-capability';}, f => {f.c.publicNewHireAccessToken = '';},
    f => {f.c.employeeCenterAuthGeneration += 2;}, f => {f.c.auth.currentUser={uid:'replacement'};},
    f => {f.c.currentUser={uid:'replacement'};}, f => f.node('modal-newhire-w4-form').classList.remove('open')]) {
    const f = fixture(); f.open(); change(f); let fieldReads = 0;
    Object.defineProperty(f.node('nh-w4-ssn'), 'value', {get() {fieldReads++; throw Error('old private field read');}});
    await f.c.saveNewHireW4Form(); assert.equal(f.calls.length, 0); assert.equal(fieldReads, 0); assert.equal(f.closed.length, 0);
  }
});

test('current opened W4 retains successful save close and single refresh behavior', async () => {
  const f = fixture(); f.open(); const pending = f.c.saveNewHireW4Form();
  assert.equal(f.calls.length, 1); assert.equal(f.calls[0].body.intakeId, 'intake-a'); assert.equal(f.calls[0].body.token, 'capability-a');
  assert.equal(f.calls[0].body.payload.ssn, '000-00-0000'); f.calls[0].resolve(reply()); await pending;
  assert.deepEqual(f.closed, ['modal-newhire-w4-form']); assert.equal(f.reads.length, 1); assert.equal(f.messages.at(-1), 'Federal W-4 saved to intake packet.');
  f.open(); assert.equal(f.node('save-newhire-w4-btn').disabled, false, 'existing opener restores the next form controls');
});

test('late W4 response cannot close or reset a newly opened form even for the same intake', async () => {
  for (const different of [false, true]) for (const failure of [false, true]) {
    const f = fixture(); f.open(); const old = f.c.saveNewHireW4Form();
    if (different) f.switch(); f.open(); const currentOwner = f.c.currentNewHireW4Context;
    f.node('save-newhire-w4-btn').disabled = true; f.node('save-newhire-w4-btn').textContent = 'New form operation';
    failure ? f.calls[0].reject(Error('PRIVATE old error')) : f.calls[0].resolve(reply()); await old;
    assert.equal(f.c.currentNewHireW4Context, currentOwner); assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0);
    assert.equal(f.node('save-newhire-w4-btn').disabled, true); assert.equal(f.node('save-newhire-w4-btn').textContent, 'New form operation');
    assert.equal(f.messages.length, 0); assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE/);
  }
});

test('close or account change during save does not publish success reopen or refresh', async () => {
  for (const change of [f => f.node('modal-newhire-w4-form').classList.remove('open'), f => {f.c.employeeCenterAuthGeneration++;}, f => f.switch()]) {
    const f = fixture(); f.open(); const pending = f.c.saveNewHireW4Form(); change(f); f.calls[0].resolve(reply()); await pending;
    assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0); assert.equal(f.messages.length, 0); assert.equal(f.calls.length, 1);
  }
});

test('post-helper owner change is fenced before the W4 continuation publishes success', async () => {
  const f = fixture(); f.open(); const original = f.c.savePublicIntakeAction;
  f.c.savePublicIntakeAction = async (...args) => {const result = await original(...args); f.open(); return result;};
  const pending = f.c.saveNewHireW4Form(); f.calls[0].resolve(reply()); await pending;
  assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0); assert.equal(f.messages.length, 0);
});

test('current failure preserves entered form and restores its controls with unconfirmed wording', async () => {
  const f = fixture(); f.open(); const pending = f.c.saveNewHireW4Form(); f.calls[0].reject(Error('PRIVATE provider secret')); await pending;
  assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0); assert.equal(f.node('nh-w4-ssn').value, '000-00-0000');
  assert.equal(f.node('save-newhire-w4-btn').disabled, false); assert.match(f.messages.at(-1), /not confirmed/);
  assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|secret/);
});

test('Office direct-save refusal still makes no public write and preserves the form', async () => {
  const f = fixture(); f.open(); f.c.publicNewHireIntakeId = null; f.c.currentUser = {uid: 'synthetic-office'};
  await f.c.saveNewHireW4Form(); assert.equal(f.calls.length, 0); assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0);
  assert.equal(f.node('save-newhire-w4-btn').disabled, false); assert.match(f.messages.at(-1), /protected employee intake link/);
  assert.equal(f.node('nh-w4-ssn').value, '000-00-0000');
});

test('cleared public-intake route with signed-in account refuses Save before any old private field read',async()=>{
 const f=fixture();f.open();f.c.publicNewHireIntakeId=null;f.c.currentUser={uid:'office'};let reads=0;
 Object.defineProperty(f.node('nh-w4-ssn'),'value',{get(){reads++;return '000-00-0000';}});
 await f.c.saveNewHireW4Form();assert.equal(reads,0);assert.equal(f.calls.length,0);assert.equal(f.closed.length,0);
 assert.match(f.messages.at(-1),/protected employee intake link/);
});
