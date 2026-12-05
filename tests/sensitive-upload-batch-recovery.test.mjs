import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page = fs.readFileSync(new URL('../projects.html', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
async function load(name) {return import('data:text/javascript;base64,' + Buffer.from(fs.readFileSync(new URL('../assets/js/security/' + name, import.meta.url))).toString('base64'));}
const {createSensitiveDocumentJourney} = await load('sensitive-document-journey.js');
const {createSensitiveUploadBatchRecovery} = await load('sensitive-upload-batch-recovery.js');
const cut = (source, a, b) => {assert.equal(source.split(a).length, 2); const start = source.indexOf(a), end = source.indexOf(b, start + a.length); assert.ok(end > start); return source.slice(start, end);};
const originalForm = cut(page, '  async function saveNewHirePayrollIdUploads()', '  // PACKET_FINAL_REVIEW_PHASE7');
// Exact candidate page delta. MAIN mode requires the actual form hook and does
// not patch it. The shared page is never written by this fixture.
export function recoveryFormSource() {
  if (originalForm.includes('sensitiveUploadBatchRecovery.run(')) return originalForm;
  let source = originalForm.replace("    let saveStage = 'upload';", "    if (publicIntakeUploadInProgress) return;\n    let uploadsConfirmed = false;\n    let saveStage = 'upload';").replace('      const uploads = [];', '      let uploads = [];');
  const begin = source.indexOf('      for (const [inputId, label] of inputs) {'), end = source.indexOf("      saveStage = 'packet';", begin);
  assert.ok(begin > 0 && end > begin);
  source = source.slice(0, begin) + "      uploads = await sensitiveUploadBatchRecovery.run(inputs, notes, (percent, state) => {\n        if (btn) btn.textContent = state?.stalled ? 'Connection slow. Keep this page open.' : `Saving payroll / ID (${percent}%)...`;\n      });\n      uploadsConfirmed = uploads.length > 0;\n" + source.slice(end);
  source = source.replace("      inputs.forEach(([inputId]) => { const input = document.getElementById(inputId); if (input) input.value = ''; });\n", '');
  source = source.replace("      toast(newHireUploadErrorMessage(e, 'Payroll / ID upload', e?.palUploadStage || saveStage));", "      toast(uploadsConfirmed ? 'Files were saved in safe holding, but the packet summary did not refresh. Do not upload them again.' : newHireUploadErrorMessage(e, 'Payroll / ID upload', e?.palUploadStage || saveStage));");
  return source;
}
function deferred() {let resolve; const promise = new Promise(r => {resolve = r;}); return {promise, resolve};}
function fixture({baseline = false, second = true, failSecond = false, refreshFailure = false, lostAck = false, clearFailure = false} = {}) {
  const nodes = new Map(), grants = [], commits = [], notices = [], states = []; let next = 0, hold;
  const file = name => ({name, size: 9, type: 'application/pdf'});
  const input = initial => {let value = initial ? 'selected' : ''; const node = {files: initial ? [initial] : []}; Object.defineProperty(node, 'value', {get: () => value, set: x => {value = x; if (x === '') node.files = [];}}); return node;};
  const firstId = 'newhire-payroll-driver-id', secondId = 'newhire-payroll-ss-card';
  nodes.set(firstId, input(file('synthetic-first.pdf'))); nodes.set(secondId, input(second ? file('synthetic-second.pdf') : null));
  nodes.set('newhire-payroll-notes', {value: ''}); nodes.set('save-newhire-payroll-id-btn', {disabled: false, textContent: ''});
  const c = vm.createContext({publicNewHireIntakeId: 'synthetic-intake', publicNewHireAccessToken: 'synthetic-only', employeeCenterAuthGeneration: 0,
    publicIntakeUploadInProgress: false, currentPublicNewHireIntake: {payrollIdUploadCount: 0}, document: {getElementById: id => nodes.get(id)},
    requireCloudConnection: () => true, ensurePublicIntakeForUpload: () => true, publicPayrollDocumentsBypassed: () => false,
    validateNewHireUploadFile: () => '', newHireUploadMetadata: () => ({contentType: 'application/pdf'}),
    toast: message => notices.push(message), newHireUploadErrorMessage: () => 'Upload is unconfirmed. Contact PAL Office before another upload.',
    refreshCurrentPublicIntakeQuiet: async () => {if (refreshFailure) throw Error('PRIVATE refresh failure');}, closeModal: () => {}, setTimeout: cb => cb(),
    createPublicIntakeUploadV2Callable: async data => {const grant = {authorizationId: 'g' + (++next), grantToken: 'synthetic-secret', path: 'quarantine/synthetic/g' + next + '.pdf', uploadUrl: 'https://example.invalid/put', contentType: 'application/pdf'}; grants.push({name: data.name, ...grant}); return {data: grant};},
    uploadNewHireFileResumable: async () => {if (hold) {const pending = hold; hold = undefined; pending.ready.resolve(); await pending.release.promise;}},
    finalizePublicIntakeUploadV2Callable: async data => {
      const grant = grants.find(g => g.authorizationId === data.authorizationId);
      if (failSecond && grant.name === 'synthetic-second.pdf') throw Object.assign(Error('PRIVATE simulated denial'), {code: 'functions/permission-denied'});
      commits.push(grant.authorizationId);
      if (lostAck) throw Object.assign(Error('PRIVATE lost acknowledgement'), {code: 'functions/permission-denied'});
      return {data: {status: 'quarantined', totalCount: commits.length, record: {path: grant.path, securityStatus: 'quarantined', downloadable: false, malwareScanStatus: 'pending'}}};
    }});
  vm.runInContext(cut(page, '  function isTransientIntakeConfirmationError(', '  async function saveNewHireCertUploads()') + '\n' + (baseline ? originalForm : recoveryFormSource()), c, {timeout: 1000});
  c.sensitiveDocumentJourney = createSensitiveDocumentJourney({captureUploadContext: () => c.capturePublicIntakeUploadContext(), captureReviewContext: () => null,
    upload: (...args) => c.uploadNewHireFormFile(...args), loadStatus: () => {}, loadApprovals: () => {}, approve: () => {}, requestDownload: () => {}, requestReview: () => {}, publish: state => states.push(state)});
  const recoveryPorts={captureContext: () => c.capturePublicIntakeUploadContext(), readFile: id => nodes.get(id)?.files?.[0],
    clearFile: (id, expected) => {if (clearFailure) throw Error('PRIVATE DOM failure'); const node = nodes.get(id); if (node?.files?.[0] === expected) node.value = '';},
    upload: (...args) => c.sensitiveDocumentJourney.upload(...args)};
  if(originalForm.includes('sensitiveUploadBatchRecovery.run(')){
    c.createSensitiveUploadBatchRecovery=ports=>{
      // Exercise MAIN's actual mount/ports; only the explicit DOM-failure case
      // injects its named throwing port. All normal behavior stays page-owned.
      if(clearFailure)ports.clearFile=recoveryPorts.clearFile;
      return createSensitiveUploadBatchRecovery(ports);
    };
    c.window = {}; c.sensitiveUploadConfirmationEnabled = () => false;
    vm.runInContext(cut(page,'  const sensitiveUploadBatchRecovery = createSensitiveUploadBatchRecovery({','  window.loadSensitiveVaultForReview =')+'\nglobalThis.sensitiveUploadBatchRecovery=sensitiveUploadBatchRecovery;',c,{timeout:1000});
    assert.equal((page.match(/sensitiveUploadBatchRecovery.invalidate\(\)/g)||[]).length,2,'Auth and logout both invalidate recovery');
  }else c.sensitiveUploadBatchRecovery=createSensitiveUploadBatchRecovery(recoveryPorts);
  return {c, nodes, grants, commits, notices, states, firstId, secondId, save: () => c.saveNewHirePayrollIdUploads(),
    replaceFirst: () => {const replacement = file('synthetic-replacement.pdf'); nodes.get(firstId).files = [replacement]; return replacement;},
    accountChange() {c.employeeCenterAuthGeneration++; c.sensitiveUploadBatchRecovery.invalidate();},
    holdPut() {hold = {ready: deferred(), release: deferred()}; return {ready: hold.ready.promise, release: hold.release.resolve};}
  };
}

test('pre-integration actual form reproduces the confirmed-first-file duplicate after a later failure', async t => {
  if (originalForm.includes('sensitiveUploadBatchRecovery.run(')) {t.skip('historical baseline reproduction only; integrated form is tested below'); return;}
  const f = fixture({baseline: true, failSecond: true}); await f.save(); assert.equal(f.nodes.get(f.firstId).files.length, 1);
  await f.save(); assert.equal(f.grants.filter(g => g.name === 'synthetic-first.pdf').length, 2); assert.equal(f.commits.length, 2);
});

test('partial batch confirmation retires only that selection; explicit retry cannot resend either confirmed or uncertain file', async () => {
  const f = fixture({failSecond: true}); await f.save();
  assert.equal(f.nodes.get(f.firstId).files.length, 0); assert.equal(f.nodes.get(f.secondId).files.length, 1);
  assert.equal(f.commits.length, 1); assert.equal(f.grants.length, 2); await f.save();
  assert.equal(f.grants.length, 2); assert.equal(f.commits.length, 1); assert.match(f.notices.at(-1), /unconfirmed/);
});

test('summary refresh failure after confirmed files cannot reupload them and is not called an attachment failure', async () => {
  const f = fixture({refreshFailure: true}); await f.save(); assert.equal(f.commits.length, 2);
  assert.equal(f.nodes.get(f.firstId).files.length, 0); assert.equal(f.nodes.get(f.secondId).files.length, 0);
  assert.match(f.notices.at(-1), /saved in safe holding.*summary did not refresh/);
  await f.save(); assert.equal(f.grants.length, 2); assert.equal(f.commits.length, 2);
});

test('a committed but lost acknowledgement preserves the file and cannot produce a replacement grant', async () => {
  const f = fixture({second: false, lostAck: true}); await f.save(); assert.equal(f.commits.length, 1);
  assert.equal(f.nodes.get(f.firstId).files.length, 1); await f.save(); assert.equal(f.grants.length, 1); assert.equal(f.commits.length, 1);
  assert.ok(f.states.every(state => state.phase !== 'held')); assert.doesNotMatch(f.notices.join(''), /PRIVATE|secret|https:/);
});

test('overlapping Save clicks leave the original batch busy and do not create another grant', async () => {
  const f = fixture({second: false}), held = f.holdPut(), saving = f.save(); await held.ready;
  await f.save(); assert.equal(f.grants.length, 1); assert.equal(f.c.publicIntakeUploadInProgress, true);
  held.release(); await saving; assert.equal(f.commits.length, 1); assert.equal(f.c.publicIntakeUploadInProgress, false);
});

test('account changes during upload retain the selection and block same-page reconciliation-free restart', async () => {
  const f = fixture({second: false}), held = f.holdPut(), saving = f.save(); await held.ready; f.accountChange(); held.release(); await saving;
  assert.equal(f.commits.length, 0); assert.equal(f.nodes.get(f.firstId).files.length, 1); await f.save(); assert.equal(f.grants.length, 1);
});

test('a newer File selected during upload survives the old receipt and is not included in that batch', async () => {
  const f = fixture({second: false}), held = f.holdPut(), saving = f.save(); await held.ready;
  const newer = f.replaceFirst(); held.release(); await saving;
  assert.equal(f.commits.length, 1); assert.equal(f.nodes.get(f.firstId).files[0], newer); assert.equal(f.grants.length, 1);
});

test('failed UI retirement keeps the confirmed receipt rather than reuploading the unchanged File', async () => {
  const f = fixture({second: false, clearFailure: true, refreshFailure: true}); await f.save(); assert.equal(f.nodes.get(f.firstId).files.length, 1);
  await f.save(); assert.equal(f.grants.length, 1); assert.equal(f.commits.length, 1);
});

test('completed retired receipts do not transfer authority or unnecessarily block a fresh-session new File', async () => {
  const f = fixture({second: false}); await f.save(); f.accountChange(); const newer = f.replaceFirst();
  await f.save(); assert.equal(f.grants.length, 2); assert.equal(f.grants[1].name, newer.name); assert.equal(f.commits.length, 2);
});

test('invalid receipts remain unconfirmed and do not clear the selection or allow another grant', async () => {
  const f = fixture({second: false}); f.c.finalizePublicIntakeUploadV2Callable = async () => ({data: {status: 'clean', totalCount: 1}});
  await f.save(); assert.equal(f.nodes.get(f.firstId).files.length, 1); await f.save(); assert.equal(f.grants.length, 1);
});
