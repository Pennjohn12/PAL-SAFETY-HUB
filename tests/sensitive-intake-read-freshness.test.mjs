import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {assert.equal(page.split(start).length, 2); const a = page.indexOf(start), b = page.indexOf(end, a + start.length); assert.ok(b > a); return page.slice(a, b);}
const helper = page.includes('  function beginPublicIntakeRead()') ? section('  function beginPublicIntakeRead()', '  // PUBLIC_NEWHIRE_ROUTE_ORIENTATION_FIX_2026_05_15') : '';
const reads = section('  async function loadPublicNewHireIntake()', '  async function savePublicIntakeAction(')
  + section('  async function refreshCurrentPublicIntakeQuiet()', '  async function finalSubmitPublicNewHirePacket()');
function fixture() {
  const nodes = new Map(['public-intake-status-card', 'public-intake-form-card', 'public-payroll-id-status', 'pub-nh-name'].map(id => [id, {textContent: '', innerHTML: '', value: '', style: {}}]));
  const calls = [], errors = [], checklists = [];
  const c = vm.createContext({publicNewHireIntakeId: 'intake-a', publicNewHireAccessToken: 'capability-a',
    publicIntakeReadGeneration: 0, employeeCenterAuthGeneration: 0, publicNewHireIntakeLoaded: false,
    currentPublicNewHireIntake: null, publicNewHireWizardStep: 0,
    recordedPayrollUploadCount: row => Number.isSafeInteger(row?.payrollIdUploadCount) ? row.payrollIdUploadCount : 0,
    getPublicIntakeV2Callable: body => new Promise((resolve, reject) => calls.push({body, resolve, reject})),
    document: {getElementById: id => nodes.get(id)}, isArchivedRecord: () => false, esc: value => String(value ?? ''), newHireStatusClass: () => '',
    updatePublicPacketChecklist: row => checklists.push(row), showPublicNewHireWizardStep() {}, console: {error: (...args) => errors.push(args), warn: (...args) => errors.push(args)}});
  vm.runInContext(helper + reads, c, {timeout: 1000});
  return {c, nodes, calls, errors, checklists, snapshot: () => JSON.stringify([...nodes]),
    context(id, token) {c.publicNewHireIntakeId = id; c.publicNewHireAccessToken = token;}};
}
const reply = (id, name = id) => ({data: {intake: {id, name, payrollIdUploadCount: 2}}});
test('late public read cannot replace the current intake after its capability changes', async () => {
  for (const method of ['loadPublicNewHireIntake', 'refreshCurrentPublicIntakeQuiet']) {
    const f = fixture(), old = f.c[method]();
    f.context('intake-b', 'capability-b'); const current = {id: 'intake-b'}; f.c.currentPublicNewHireIntake = current;
    const view = f.snapshot(); f.calls[0].resolve(reply('intake-a', 'PRIVATE OLD')); await old;
    assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.snapshot(), view);
    assert.equal(f.checklists.length, 0); assert.equal(f.errors.length, 0);
  }
});
test('newer load or refresh wins over older success and failure for the same intake', async () => {
  for (const first of ['loadPublicNewHireIntake', 'refreshCurrentPublicIntakeQuiet'])
    for (const second of ['loadPublicNewHireIntake', 'refreshCurrentPublicIntakeQuiet'])
      for (const failure of [false, true]) {
        const f = fixture(), old = f.c[first](), newer = f.c[second]();
        f.calls[1].resolve(reply('intake-a', 'CURRENT')); await newer;
        const current = f.c.currentPublicNewHireIntake, view = f.snapshot(), checks = f.checklists.length;
        failure ? f.calls[0].reject(Error('PRIVATE stale provider failure')) : f.calls[0].resolve(reply('intake-a', 'PRIVATE OLD'));
        await old;
        assert.equal(f.c.currentPublicNewHireIntake, current); assert.equal(f.snapshot(), view);
        assert.equal(f.checklists.length, checks); assert.equal(f.errors.length, 0); assert.equal(f.calls.length, 2);
      }
});

test('Auth generation changes discard pending read results and raw errors without new requests', async () => {
  for (const method of ['loadPublicNewHireIntake', 'refreshCurrentPublicIntakeQuiet']) for (const failure of [false, true]) {
    const f = fixture(), pending = f.c[method](); f.c.employeeCenterAuthGeneration++;
    const view = f.snapshot();
    failure ? f.calls[0].reject(Error('PRIVATE old account failure')) : f.calls[0].resolve(reply('intake-a', 'PRIVATE OLD'));
    await pending;
    assert.equal(f.c.currentPublicNewHireIntake, null); assert.equal(f.snapshot(), view);
    assert.equal(f.errors.length, 0); assert.equal(f.checklists.length, 0); assert.equal(f.calls.length, 1);
  }
});

test('capability A-B-A read sequence cannot resurrect the original reply', async () => {
  const f = fixture(), old = f.c.loadPublicNewHireIntake();
  f.context('intake-b', 'capability-b'); const middle = f.c.refreshCurrentPublicIntakeQuiet();
  f.context('intake-a', 'capability-a'); const current = f.c.loadPublicNewHireIntake();
  f.calls[2].resolve(reply('intake-a', 'CURRENT')); await current;
  f.calls[0].resolve(reply('intake-a', 'PRIVATE ORIGINAL')); f.calls[1].resolve(reply('intake-b', 'PRIVATE MIDDLE'));
  await Promise.all([old, middle]); assert.equal(f.c.currentPublicNewHireIntake.name, 'CURRENT');
  assert.equal(f.nodes.get('pub-nh-name').value, 'CURRENT'); assert.equal(f.checklists.length, 1);
});

test('pending initial read does not block the existing Auth observer from starting its replacement', async () => {
  const f = fixture(), old = f.c.loadPublicNewHireIntake();
  assert.equal(f.c.publicNewHireIntakeLoaded, false);
  f.c.employeeCenterAuthGeneration++;
  // Same condition used by the unchanged real Auth observer.
  const replacement = !f.c.publicNewHireIntakeLoaded ? f.c.loadPublicNewHireIntake() : undefined;
  assert.equal(f.calls.length, 2); f.calls[1].resolve(reply('intake-a', 'CURRENT')); await replacement;
  assert.equal(f.c.publicNewHireIntakeLoaded, true);
  f.calls[0].reject(Error('PRIVATE original failure')); await old;
  assert.equal(f.c.publicNewHireIntakeLoaded, true); assert.equal(f.c.currentPublicNewHireIntake.name, 'CURRENT');
});

test('wrong intake replies are not adopted and current failures never log provider details', async () => {
  for (const method of ['loadPublicNewHireIntake', 'refreshCurrentPublicIntakeQuiet']) {
    const f = fixture(), pending = f.c[method](); f.calls[0].resolve(reply('intake-b', 'PRIVATE WRONG')); await pending;
    assert.equal(f.c.currentPublicNewHireIntake, null); assert.doesNotMatch(f.snapshot(), /PRIVATE WRONG/);
    assert.equal(f.errors.length, 1); assert.equal(f.errors[0].length, 1);
    const failed = f.c[method](); f.calls[1].reject(Error('PRIVATE token capability-a')); await failed;
    assert.doesNotMatch(JSON.stringify(f.errors), /PRIVATE|capability-a/); assert.equal(f.calls.length, 2);
  }
});

test('missing capability sends no request and invalidates an earlier outstanding load', async () => {
  const f = fixture(), old = f.c.loadPublicNewHireIntake();
  f.context('intake-a', ''); await f.c.loadPublicNewHireIntake(); await f.c.refreshCurrentPublicIntakeQuiet();
  const view = f.snapshot(); f.calls[0].resolve(reply('intake-a', 'PRIVATE OLD')); await old;
  assert.equal(f.calls.length, 1); assert.equal(f.c.currentPublicNewHireIntake, null); assert.equal(f.snapshot(), view);
});
