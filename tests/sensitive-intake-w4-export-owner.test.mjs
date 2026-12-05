import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

// Actual page functions; all fields, accounts and export ports are synthetic.
// No browser, filesystem export, network, native print, or real personal data.
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(start, end) {
  assert.equal(page.split(start).length, 2);
  const a = page.indexOf(start), b = page.indexOf(end, a + start.length);
  assert.ok(b > a); return page.slice(a, b);
}
const source = section('  function openNewHireW4Form(', '  async function saveNewHireW4Form()')
  + section('  function clearMyEmployeeCenterPrivateState()', '  function currentEmployeeCenterData()')
  + section('  function closeProtectedPayrollReview()', '  function protectedPayrollReviewContextAllowed()')
  + section('  function clearSensitiveVaultView()', '  // Shares the download epoch:')
  + section('  function retireDocumentMfaChallenge()', '  if (PAL_DOCUMENT_MFA_CHALLENGE_ENABLED')
  + section('  function showView(id)', '  function showRegister()')
  + section('  async function doLogout()', '  //  PROJECTS');
// Exact callback prefix through its real public-intake return. Excludes unrelated
// signed-in Office bootstrap after that return, not any W-4 cleanup code.
const authPrefix = section('  onAuthStateChanged(auth, async user => {', '    if (user) {');

function fixture() {
  const nodes = new Map(), dispatches = [], blobs = [], reads = [];
  function node(id) {
    if (!nodes.has(id)) {
      let value = ''; const classes = new Set();
      nodes.set(id, {get value() {if (id.startsWith('nh-w4-')) reads.push(id); return value;},
        set value(v) {value = v;}, textContent: '', replaceChildren() {},
        classList: {add: x => classes.add(x), remove: x => classes.delete(x), contains: x => classes.has(x)}});
    }
    return nodes.get(id);
  }
  const account = {uid: 'synthetic-owner'};
  const c = vm.createContext({currentUser: account, auth: {currentUser: account}, currentUserProfile: {},
    publicNewHireIntakeId: 'synthetic-intake-a', publicNewHireAccessToken: 'synthetic-capability-a',
    currentPublicNewHireIntake: {id: 'synthetic-intake-a', name: 'Synthetic Owner'}, allNewHireIntakes: [],
    currentNewHireW4Id: null, currentNewHireW4Context: null, employeeCenterAuthGeneration: 0,
    employeeCenterRequestGeneration: 0, myEmployeeCenterData: null, myEmployeeCenterDataUid: null,
    protectedPayrollReviewEpoch: 0, protectedPayrollReview: null, documentMfaNavigationEpoch: 0,
    publicSafetySignProjectId: '', publicSafetySignFormId: '', publicSafetySignToken: '', publicDailyAccessToken: '',
    publicTicketSignProjectId: '', publicTicketSignTicketId: '', publicTicketSignToken: '', publicNewHireIntakeLoaded: true,
    unsubProjects: null, URLSearchParams,
    document: {getElementById: node, querySelectorAll: () => []},
    splitEmployeeName: () => ({firstName: 'Synthetic', lastName: 'Owner'}), esc: x => String(x), todayISO: () => '2026-11-16',
    toast() {}, sessionStorage: {removeItem() {}}, setTimeout() {},
    sensitiveDocumentMfaChallenge: {accountChanged() {}, navigationChanged() {}},
    sensitiveDocumentJourney: {clear() {}}, sensitiveUploadBatchRecovery: {invalidate() {}},
    invalidateSensitiveDocumentReviewContext() {}, resetLocalBackupVerification() {},
    clearOfficeDocumentCacheState() {}, // Actual Office retirement is tested separately; public W4 assertions stay intact.
    loadPublicNewHireIntake() {throw Error('unexpected load');},
    signOut: async auth => {auth.currentUser = null;},
    Blob: class {constructor(parts) {this.html = parts.join(''); blobs.push(this);}},
    URL: {createObjectURL: () => 'blob:synthetic-only', revokeObjectURL() {}},
    window: {location: {search: ''}, open: (...args) => {dispatches.push({kind: 'print', args, html: blobs.at(-1)?.html}); return {}; }},
    downloadHtmlDocument: (name, html) => dispatches.push({kind: 'download', name, html}),
    onAuthStateChanged: (_auth, callback) => {c.authCallback = callback;}});
  vm.runInContext(source + authPrefix + '\n});', c, {timeout: 1000});
  c.openNewHireW4Form(c.publicNewHireIntakeId);
  node('nh-w4-ssn').value = '000-00-0000'; node('nh-w4-address').value = 'Synthetic address';
  reads.length = 0;
  return {c, node, reads, blobs, dispatches};
}

for (const method of ['printNewHireW4Form', 'downloadNewHireW4Form']) {
  test(`${method}: current public-intake owner may export synthetic draft`, () => {
    const f = fixture(); assert.equal(f.c.isCurrentNewHireW4FormContext(f.c.currentNewHireW4Context), true);
    f.c[method](); assert.equal(f.dispatches.length, 1); assert.ok(f.reads.length > 0);
    assert.match(f.dispatches[0].html, /000-00-0000/);
  });
  for (const [label, change] of [
    ['intake changed (direct owner invalidation, not a route simulation)', f => {f.c.publicNewHireIntakeId = 'synthetic-intake-b';}],
    ['capability replaced', f => {f.c.publicNewHireAccessToken = 'synthetic-replacement';}],
    ['capability cleared', f => {f.c.publicNewHireAccessToken = '';}],
    ['Auth generation changed', f => {f.c.employeeCenterAuthGeneration++;}],
    ['modal closed', f => {f.node('modal-newhire-w4-form').classList.remove('open');}],
    ['same-UID Firebase account object replaced before callback', f => {f.c.auth.currentUser = {uid: f.c.currentUser.uid};}],
    ['same-UID page account object replaced before callback', f => {f.c.currentUser = {uid: f.c.currentUser.uid};}],
    ['actual logout completed', async f => {await f.c.doLogout();}],
    ['actual Auth callback public route with different account', async f => {
      const next = {uid: 'synthetic-other-owner'}; f.c.auth.currentUser = next; await f.c.authCallback(next);
    }],
  ]) test(`${method}: ${label} must not read or export former-owner fields`, async () => {
    const f = fixture(); await change(f);
    f.c[method]();
    assert.deepEqual({privateReads: f.reads.length, exports: f.dispatches.length, blobs: f.blobs.length},
      {privateReads: 0, exports: 0, blobs: 0});
  });
}

for (const label of ['logout', 'Auth callback']) test(`${label} must retire visible W-4 private fields`, async () => {
  const f = fixture();
  if (label === 'logout') await f.c.doLogout();
  else {const next = {uid: 'synthetic-other-owner'}; f.c.auth.currentUser = next; await f.c.authCallback(next);}
  assert.deepEqual({ssn: f.node('nh-w4-ssn').value, address: f.node('nh-w4-address').value,
    open: f.node('modal-newhire-w4-form').classList.contains('open')}, {ssn: '', address: '', open: false});
});

for(const method of ['printNewHireW4Form','downloadNewHireW4Form'])test(method+': owner invalidated while constructing draft never publishes it',()=>{
 const f=fixture();const original=f.c.getCurrentNewHireW4FormData;
 f.c.getCurrentNewHireW4FormData=()=>{const data=original();f.c.employeeCenterAuthGeneration++;return data;};
 f.c[method]();assert.ok(f.reads.length>0);assert.equal(f.dispatches.length,0);assert.equal(f.blobs.length,0);
});

test('Auth retirement clears every known W4 value and both owner identifiers',async()=>{
 const f=fixture();const ids=[...page.slice(page.indexOf('  function openNewHireW4Form('),page.indexOf('  function isCurrentNewHireW4FormContext(')).matchAll(/set\('(nh-w4-[^']+)'/g)].map(x=>x[1]);
 assert.equal(ids.length,18);for(const id of ids)f.node(id).value='Synthetic private draft';
 const next={uid:'new-owner'};f.c.auth.currentUser=next;await f.c.authCallback(next);
 for(const id of ids)assert.equal(f.node(id).value,'',id);
 assert.equal(f.c.currentNewHireW4Context,null);assert.equal(f.c.currentNewHireW4Id,null);
});

for(const source of ['ordinary-list','public-record'])test('W4 opener never reads legacy private prefill from '+source,()=>{
 const f=fixture(),row={id:f.c.publicNewHireIntakeId,name:'Synthetic Owner'};let reads=0;
 Object.defineProperty(row,'w4Form',{get(){reads++;throw Error('PRIVATE W4 getter');}});
 if(source==='ordinary-list')f.c.allNewHireIntakes=[row];else f.c.currentPublicNewHireIntake=row;
 f.c.openNewHireW4Form(row.id);assert.equal(reads,0);assert.equal(f.node('nh-w4-first-name').value,'Synthetic');
 assert.equal(f.node('nh-w4-last-name').value,'Owner');assert.equal(f.node('nh-w4-ssn').value,'');assert.equal(f.node('nh-w4-address').value,'');
 assert.equal(f.node('nh-w4-multiple-jobs').value,'No');assert.equal(f.c.isCurrentNewHireW4FormContext(f.c.currentNewHireW4Context),true);
});

test('legacy W4 canaries cannot prefill or export but current employee input remains exportable',()=>{
 const f=fixture(),privateForm={firstName:'PRIVATE_FIRST',lastName:'PRIVATE_LAST',address:'PRIVATE_ADDRESS',ssn:'PRIVATE_SSN',signature:'PRIVATE_SIGNATURE',dateSigned:'PRIVATE_DATE'};
 f.c.allNewHireIntakes=[{id:f.c.publicNewHireIntakeId,name:'Synthetic Owner',w4Form:privateForm}];
 f.c.openNewHireW4Form(f.c.publicNewHireIntakeId);f.c.downloadNewHireW4Form();
 assert.doesNotMatch(f.dispatches.at(-1).html,/PRIVATE_/);
 f.node('nh-w4-ssn').value='000-00-0000';f.node('nh-w4-signature').value='Current Synthetic Signature';f.c.printNewHireW4Form();
 assert.match(f.dispatches.at(-1).html,/000-00-0000/);assert.match(f.dispatches.at(-1).html,/Current Synthetic Signature/);
 assert.doesNotMatch(f.dispatches.at(-1).html,/PRIVATE_/);
});
