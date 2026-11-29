import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { bindEmployeeCertificationUpload } from '../assets/js/employee-certification-upload.mjs';
import { dateOnly, selectCurrentCertifications } from '../assets/js/employee-certification-current.mjs';
import policy from '../functions/employee-certification-renewal.js';

function fixture(transport) {
  const element = () => ({ listeners: new Map(), addEventListener(key, fn) { this.listeners.set(key, fn); },
    fire(key) { return this.listeners.get(key)?.({ preventDefault() {} }); } });
  const form = element(), entry = element(), status = element(), cancel = element(), submit = element();
  let session = { uid: 'synthetic', generation: 1, available: true };
  let resets = 0;
  form.elements = { certificate: { files: [{ name: 'synthetic.pdf', type: 'application/pdf', size: 12 }] },
    certType: { value: 'OSHA 30' }, certTitle: { value: 'Training' },
    issueDate: { value: '2026-01-01' }, expirationDate: { value: '2027-01-01' } };
  form.querySelector = query => query === '[data-cancel]' ? cancel : submit;
  form.reset = () => { resets++; };
  const controller = bindEmployeeCertificationUpload({ form, entry, status, getSession: () => session, transport });
  return { form, entry, status, cancel, submit, setSession(value) { session = value; }, get resets() { return resets; }, ...controller };
}
const receipt = { reviewStatus: 'pending', uploadState: 'finalized', submissionId: 'synthetic' };
test('disabled default cannot open or submit', async () => {
  const f = fixture();
  f.entry.fire('click'); await f.form.fire('submit');
  assert.equal(f.entry.disabled, true); assert.equal(f.form.hidden, true);
  assert.match(f.status.textContent, /not available/);
});
test('pending receipt requires finalized upload before reporting submission', async () => {
  let packet;
  const f = fixture(async value => { packet = value; return receipt; });
  f.entry.fire('click'); await f.form.fire('submit');
  assert.deepEqual(Object.keys(packet).sort(), ['expirationDate', 'file', 'issueDate', 'title', 'type']);
  assert.match(f.status.textContent, /submitted for review/);
  assert.equal(f.form.hidden, true);
});
test('malformed receipt and rejected transport cannot report success', async () => {
  for (const transport of [async () => ({ ...receipt, uploadState: 'awaiting-upload' }), async () => { throw Error(); }]) {
    const f = fixture(transport);
    f.entry.fire('click'); await f.form.fire('submit');
    assert.match(f.status.textContent, /Could not confirm/);
    assert.equal(f.form.hidden, false); assert.equal(f.submit.disabled, false);
  }
});
test('invalid file cannot reach transport', async () => {
  let called = false;
  const f = fixture(async () => { called = true; });
  f.form.elements.certificate.files[0].name = 'pdf';
  f.entry.fire('click'); await f.form.fire('submit');
  assert.equal(called, false);
});
test('cancel or same-UID auth change invalidates in-flight result and duplicate submission', async () => {
  for (const authChange of [true, false]) {
    let resolve, calls = 0;
    const f = fixture(() => { calls++; return new Promise(r => { resolve = r; }); });
    f.entry.fire('click');
    const run = f.form.fire('submit');
    await f.form.fire('submit');
    assert.equal(calls, 1);
    assert.match(f.status.textContent, /Submitting/);
    if (authChange) { f.setSession({ uid: 'synthetic', generation: 2, available: false }); f.reset(); }
    else f.cancel.fire('click');
    resolve(receipt); await run;
    assert.equal(f.form.hidden, true);
    assert.doesNotMatch(f.status.textContent, /submitted for review/);
  }
});
test('browser date and current policy functions are exact mirrors', () => {
  assert.equal(dateOnly.toString().replaceAll('\r', ''), policy.dateOnly.toString().replaceAll('\r', ''));
  assert.equal(selectCurrentCertifications.toString().replaceAll('\r', ''), policy.selectCurrentCertifications.toString().replaceAll('\r', ''));
  const browser = readFileSync(new URL('../assets/js/employee-certification-current.mjs', import.meta.url), 'utf8').replaceAll('\r', '');
  const server = readFileSync(new URL('../functions/employee-certification-renewal.js', import.meta.url), 'utf8').replaceAll('\r', '');
  for (const name of ['fail', 'dateOnly', 'archived', 'category', 'accepted', 'selectCurrentCertifications']) {
    const body = source => source.match(new RegExp('^function ' + name + '\\(.*?(?=^function |^export |(?![\\s\\S]))', 'ms'))?.[0].trim();
    assert.equal(body(browser), body(server), name);
  }
});

test('certification civil days use New York dates and ignore DST hours', async () => {
  const { certificationCivilDay, certificationDaysUntil } = await import('../assets/js/employee-certification-current.mjs');
  assert.equal(certificationCivilDay(new Date('2026-11-02T03:00:00Z')), '2026-11-01');
  assert.equal(certificationDaysUntil('2026-11-02', new Date('2026-11-01T12:00:00Z')), 1);
  assert.equal(certificationDaysUntil('2026-11-01', new Date('2026-11-02T12:00:00Z')), -1);
  assert.equal(certificationDaysUntil('2026-12-01', new Date('2026-11-01T12:00:00Z')), 30);
  assert.equal(certificationDaysUntil('2026-03-09', new Date('2026-03-08T12:00:00Z')), 1);
  assert.equal(certificationDaysUntil('2026-02-30'), null);
  assert.equal(certificationDaysUntil(''), null);
});
