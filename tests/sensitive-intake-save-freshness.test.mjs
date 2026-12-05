import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const helper = section('  function beginPublicIntakeRead()', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15');
const save = section('  async function savePublicIntakeAction(', '  function openPublicNewHireOrientationForm()');
function fixture() {
  const writes = [], reads = [], errors = [], messages = [], closed = [], nodes = new Map();
  const node = id => {if (!nodes.has(id)) {const classes = new Set(); nodes.set(id, {value: id === 'nh-w4-ssn' ? '000-00-0000' : 'Synthetic', textContent: '', innerHTML: '', disabled: false, style: {}, classList: {add: x => classes.add(x), contains: x => classes.has(x)}});} return nodes.get(id);};
  const c = vm.createContext({publicNewHireIntakeId: 'intake-a', publicNewHireAccessToken: 'capability-a', employeeCenterAuthGeneration: 0,
    publicIntakeReadGeneration: 0, currentPublicNewHireIntake: {id: 'intake-a', name: 'BEFORE'}, allNewHireIntakes: [],
    currentUser: null, currentNewHireW4Id: 'intake-a', currentNewHireW4Context: null, document: {getElementById: node}, splitEmployeeName: () => ({firstName: 'Synthetic', lastName: 'Person'}),
    updatePublicIntakeV2Callable: body => new Promise((resolve, reject) => writes.push({body, resolve, reject})),
    getPublicIntakeV2Callable: body => new Promise((resolve, reject) => reads.push({body, resolve, reject})),
    publicPayrollDocumentsBypassed: () => false, requireCloudConnection: () => true,
    toast: value => messages.push(value), closeModal: id => closed.push(id),
    console: {error: (...args) => errors.push(args), warn: (...args) => errors.push(args)},
    serverTimestamp: () => 'synthetic-time', updatePublicPacketChecklist() {}, loadPublicNewHireIntake: async () => {reads.push({refresh: true});}});
  vm.runInContext(helper + save, c, {timeout: 1000});
  return {c, writes, reads, errors, messages, closed, node,
    switch() {c.publicNewHireIntakeId = 'intake-b'; c.publicNewHireAccessToken = 'capability-b'; c.currentPublicNewHireIntake = {id: 'intake-b', name: 'CURRENT'};}};
}
const reply = (id = 'intake-a', name = 'AFTER') => ({data: {intake: {id, name, w4Completed: true}}});
test('late save reply rejects rather than replacing a newly selected intake or reporting success', async () => {
  const f = fixture(), pending = f.c.savePublicIntakeAction('basic', {name: 'Synthetic'});
  f.switch(); const current = f.c.currentPublicNewHireIntake;
  f.writes[0].resolve(reply());
  await assert.rejects(pending, /not confirmed/);
  assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 0);
  assert.equal(f.writes[0].body.intakeId, 'intake-a'); assert.equal(f.writes[0].body.token, 'capability-a');
});

test('valid matching save publishes only its server reply and returns the same minimized data', async () => {
  const f = fixture(), payload = {completed: true}, pending = f.c.savePublicIntakeAction('w4', payload), result = reply();
  f.writes[0].resolve(result); assert.equal(await pending, result.data); assert.equal(f.c.currentPublicNewHireIntake, result.data.intake);
  assert.equal(f.writes[0].body.payload, payload); assert.equal(f.writes[0].body.action, 'w4');
  assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 0);
});

test('newer saves win while earlier committed or failed requests remain locally unconfirmed', async () => {
  for (const failure of [false, true]) {
    const f = fixture(), old = f.c.savePublicIntakeAction('basic', {}), newer = f.c.savePublicIntakeAction('w4', {});
    f.writes[1].resolve(reply('intake-a', 'CURRENT')); await newer; const current = f.c.currentPublicNewHireIntake;
    failure ? f.writes[0].reject(Error('PRIVATE capability-a provider failure')) : f.writes[0].resolve(reply('intake-a', 'OLD'));
    await assert.rejects(old, error => /not confirmed/.test(error.message) && !/PRIVATE|capability-a/.test(error.message));
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.writes.length, 2); assert.equal(f.reads.length, 0);
  }
});

test('Auth change and capability A-B-A request sequence cannot adopt old save success or error details', async () => {
  for (const auth of [false, true]) for (const failure of [false, true]) {
    const f = fixture(), old = f.c.savePublicIntakeAction('basic', {});
    if (auth) f.c.employeeCenterAuthGeneration += 2;
    else {f.switch(); f.c.beginPublicIntakeRead(); f.c.publicNewHireIntakeId = 'intake-a'; f.c.publicNewHireAccessToken = 'capability-a'; f.c.beginPublicIntakeRead();}
    const current = f.c.currentPublicNewHireIntake;
    failure ? f.writes[0].reject(Error('PRIVATE capability-a')) : f.writes[0].resolve(reply());
    await assert.rejects(old, error => /not confirmed/.test(error.message) && !/PRIVATE|capability-a/.test(error.message));
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 0);
  }
});

test('missing and wrong intake replies fail closed without replacing cache or exposing provider errors', async () => {
  for (const result of [undefined, {data: {}}, {data: {intake: {}}}, reply('intake-b')]) {
    const f = fixture(), current = f.c.currentPublicNewHireIntake, pending = f.c.savePublicIntakeAction('basic', {});
    f.writes[0].resolve(result); await assert.rejects(pending, /not confirmed/); assert.equal(f.c.currentPublicNewHireIntake, current);
  }
  const f = fixture(), failed = f.c.savePublicIntakeAction('basic', {});
  f.writes[0].reject(Error('PRIVATE secret provider details')); await assert.rejects(failed, error => /not confirmed/.test(error.message) && !/PRIVATE|secret/.test(error.message));
  f.c.publicNewHireAccessToken = ''; await assert.rejects(f.c.savePublicIntakeAction('basic', {}), /valid PAL secure intake link/);
  assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 0);
});

test('actual quiet refresh and save share publication ordering without extra requests', async () => {
  const refresh = section('  async function refreshCurrentPublicIntakeQuiet()', '  async function finalSubmitPublicNewHirePacket()');
  for (const firstSave of [false, true]) {
    const f = fixture(); vm.runInContext(refresh, f.c, {timeout: 1000});
    const old = firstSave ? f.c.savePublicIntakeAction('basic', {}) : f.c.refreshCurrentPublicIntakeQuiet();
    const newer = firstSave ? f.c.refreshCurrentPublicIntakeQuiet() : f.c.savePublicIntakeAction('basic', {});
    (firstSave ? f.reads : f.writes)[0].resolve(reply('intake-a', 'CURRENT')); await newer;
    const current = f.c.currentPublicNewHireIntake;
    (firstSave ? f.writes : f.reads)[0].resolve(reply('intake-a', 'OLD'));
    if (firstSave) await assert.rejects(old, /not confirmed/); else await old;
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 1);
  }
});

test('actual W4 caller cannot close, refresh, or show saved after a stale successful server write', async () => {
  const f = fixture(); vm.runInContext(section('  function openNewHireW4Form(', '  function getCurrentNewHireW4FormData()') + section('  async function saveNewHireW4Form()', '  function normalizedEmployeePhone'), f.c, {timeout: 1000});
  f.c.openNewHireW4Form('intake-a');
  for (const suffix of ['first-name','last-name','address','city','state','zip','ssn','filing-status','signature']) f.node('nh-w4-' + suffix).value = suffix === 'ssn' ? '000-00-0000' : 'Synthetic';
  const pending = f.c.saveNewHireW4Form(); assert.equal(f.writes.length, 1);
  assert.equal(f.writes[0].body.action, 'w4'); f.switch(); const current = f.c.currentPublicNewHireIntake;
  f.writes[0].resolve(reply()); await pending;
  assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.closed.length, 0); assert.equal(f.reads.length, 0);
  assert.equal(f.messages.some(message => message.includes('saved to intake packet')), false);
  assert.equal(f.node('nh-w4-ssn').value, '000-00-0000'); assert.equal(f.node('save-newhire-w4-btn').disabled, true, 'retired owner must not reset another context controls');
  assert.equal(f.errors.length, 1); assert.match(f.errors[0][0], /not confirmed/);
});

test('actual basic caller returns false and does not insert old intake on stale completion', async () => {
  const f = fixture(); vm.runInContext(section('  async function savePublicNewHireBasicInfoQuiet()', '  function showPublicNewHireWizardStep('), f.c, {timeout: 1000});
  const pending = f.c.savePublicNewHireBasicInfoQuiet(); f.switch(); const current = f.c.currentPublicNewHireIntake;
  f.writes[0].resolve(reply()); assert.equal(await pending, false);
  assert.equal(f.c.allNewHireIntakes.length, 0); assert.equal(f.c.currentPublicNewHireIntake, current);
  assert.equal(f.reads.length, 0); assert.equal(f.writes.length, 1);
});

test('actual minimized writer commit composes with save publication without private response or rollback claims', async () => {
  const crypto = await import('node:crypto');
  const {buildMinimizedPublicIntakeUpdateSource} = await import('../tools/package6-public-intake-update-source.mjs');
  const bundle = buildMinimizedPublicIntakeUpdateSource(), module = {exports: {}};
  new Function('require', 'module', 'exports', bundle.source)(name => {assert.equal(name, 'node:crypto'); return crypto;}, module, module.exports);
  for (const stale of [false, true]) {
    const f = fixture(), mutations = [], row = {name: 'Synthetic', publicAccess: {
      tokenHash: crypto.createHash('sha256').update('capability-a').digest('hex'), expiresAt: {toMillis: () => Date.now() + 60000}}};
    let requests = 0, readCount = 0;
    class HttpsError extends Error {constructor(code, message) {super(message); this.code = code;}}
    const service = module.exports.createMinimizedPublicIntakeUpdateCandidate({
      db: {collection: name => ({doc: id => ({path: name + '/' + id})}), runTransaction: async callback => {
        const pending = [], result = await callback({get: async ref => {readCount++; assert.equal(ref.path, 'newHireIntakes/intake-a'); return {exists: true, data: () => row};},
          set: (ref, value) => pending.push({path: ref.path, value}), update: (ref, value) => pending.push({path: ref.path, value})});
        mutations.push(...pending); return result;
      }}, FieldValue: {serverTimestamp: () => 'synthetic-time', delete: () => 'synthetic-delete-field'}, HttpsError,
      readProjectId: () => 'pal-safety-hub-staging', readActivationMode: () => 'enabled'});
    let response;
    f.c.updatePublicIntakeV2Callable = async data => {requests++; response = await service.updatePublicIntakeV2({data}); if (stale) f.switch(); return {data: response};};
    const pending = f.c.savePublicIntakeAction('w4', {completed: true, firstName: 'Synthetic', ssn: '000-00-0000'});
    if (stale) {await assert.rejects(pending, /not confirmed/); assert.equal(f.c.currentPublicNewHireIntake.id, 'intake-b');}
    else {assert.equal(await pending, response); assert.equal(f.c.currentPublicNewHireIntake.w4Completed, true);}
    assert.equal(requests, 1); assert.equal(readCount, 1); assert.equal(mutations.length, 2);
    assert.equal(mutations.find(x => x.path === 'sensitiveIntakeVaults/intake-a').value.w4Form.ssn, '000-00-0000');
    assert.equal(JSON.stringify(response).includes('000-00-0000'), false); assert.equal(Object.hasOwn(response.intake, 'w4Form'), false);
    assert.equal(f.reads.length, 0, 'no hidden retry or reconciliation read');
  }
});

test('actual final-submit caller cannot publish submitted UI after a stale submit reply', async () => {
  const f = fixture(); Object.assign(f.c, {isPublicNewHireDemoMode: () => false, setPublicNewHireWizardAlert() {},
    getNewHirePacketChecklist: () => ({w4: true}), publicNewHireRequiredMessage: () => '', esc: x => String(x)});
  vm.runInContext(section('  async function finalSubmitPublicNewHirePacket()', '  // NEW_HIRE_INTAKE_PHASE2_REVIEW_UPLOAD_2026_05_12'), f.c, {timeout: 1000});
  let started; const dispatched = new Promise(resolve => {started = resolve;});
  f.c.updatePublicIntakeV2Callable = body => new Promise((resolve, reject) => {f.writes.push({body, resolve, reject}); started();});
  const pending = f.c.finalSubmitPublicNewHirePacket(); f.reads[0].resolve(reply()); await dispatched; assert.equal(f.writes.length, 1);
  assert.equal(f.writes[0].body.action, 'submit'); f.switch(); const current = f.c.currentPublicNewHireIntake;
  f.writes[0].resolve({data: {submitted: true}}); await pending;
  assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.messages.some(x => x.includes('Packet submitted')), false);
  assert.equal(f.node('public-intake-status-card').innerHTML, ''); assert.notEqual(f.node('public-intake-form-card').style.display, 'none');
  assert.equal(f.node('public-final-submit-btn').disabled, false); assert.equal(f.writes.length, 1); assert.equal(f.reads.length, 1);
});
