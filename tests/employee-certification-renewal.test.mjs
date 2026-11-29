// Offline policy coverage; no SDK, network, or application execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { dateOnly, prepareSubmission, approveSubmission, selectCurrentCertifications } = require('../functions/employee-certification-renewal.js');
const hash = 'a'.repeat(64);
const facts = () => ({
  auth: { uid: 'owner', email: 'owner@example.invalid', emailVerified: true, disabled: false },
  profile: { uid: 'owner', email: 'owner@example.invalid', accountState: 'active', disabled: false },
  link: { authUid: 'owner', authEmailCanonical: 'owner@example.invalid', employeeId: 'employee', intakeId: '', state: 'active', version: 1, authSnapshotHash: hash, employeeSnapshotHash: hash },
  employee: { id: 'employee', snapshotHash: hash, matchCount: 1, intakeMatchCount: 0 },
  uniqueness: { known: true, activeLinksForAuth: 1, activeLinksForEmployee: 1 }, expectedVersion: 1
});
const input = () => ({ type: 'OSHA 10', title: 'OSHA 10', issueDate: '2026-11-01', expirationDate: '2027-11-01', fileName: 'certificate.pdf', contentType: 'application/pdf', size: 100 });
const now = '2026-11-18T12:00:00.000Z';
const pending = () => prepareSubmission({ facts: facts(), submissionId: 'submission', input: input(), now });
const old = { type: 'OSHA 10', title: 'OSHA 10', expirationDate: '2025-01-01', uploadedAt: '2024-01-01' };
function approval() {
  const submission = { ...pending(), objectIdentity: { path: 'quarantine/employeeCertifications/employee/submission.pdf', generation: '1', sha256: hash, size: 100, contentType: 'application/pdf' } };
  return { submission, facts: facts(), office: { allowed: true, verifiedActive: true, uid: 'office' }, scan: { trusted: true, result: 'clean', submissionId: 'submission', objectIdentity: { ...submission.objectIdentity } }, now, employeeCertifications: [old] };
}
test('calendar validation rejects impossible dates rather than declaring them valid', () => {
  assert.equal(dateOnly('2026-02-30'), null);
  assert.equal(dateOnly('2028-02-29'), '2028-02-29');
});
test('submission derives employee identity and rejects client target fields', () => {
  assert.equal(pending().employeeId, 'employee');
  assert.equal(pending().reviewStatus, 'pending');
  assert.throws(() => prepareSubmission({ facts: facts(), submissionId: 'submission', input: { ...input(), employeeId: 'other' }, now }));
});
test('revoked link cannot submit or approve a pending renewal', () => {
  const denied = facts(); denied.link.state = 'revoked';
  assert.throws(() => prepareSubmission({ facts: denied, submissionId: 'submission', input: input(), now }));
  assert.throws(() => approveSubmission({ ...approval(), facts: denied }));
});
test('pending and quarantined records never replace expired history', () => {
  assert.deepEqual(selectCurrentCertifications([old, pending()], '2026-11-18'), [old]);
});
test('review appends without mutating history and accepted renewal becomes current', () => {
  const args = approval(), before = JSON.stringify(args.employeeCertifications);
  const result = approveSubmission(args);
  assert.equal(JSON.stringify(args.employeeCertifications), before);
  assert.equal(result.certifications.length, 2);
  assert.deepEqual(selectCurrentCertifications(result.certifications, '2026-11-18'), [result.submission]);
});
test('different certification categories and historical records remain independent', () => {
  const result = approveSubmission(approval());
  const other = { ...old, type: 'OSHA 30', title: 'OSHA 30' };
  assert.deepEqual(selectCurrentCertifications([...result.certifications, other], '2026-11-18'), [result.submission, other]);
  assert.equal(result.certifications[0], old);
});
test('untrusted, infected, changed-object and wrong-submission scans cannot approve', () => {
  for (const mutate of [x => x.scan.trusted = false, x => x.scan.result = 'infected', x => x.scan.objectIdentity.generation = '2', x => x.scan.submissionId = 'other', x => x.office.allowed = false]) {
    const args = approval(); mutate(args); assert.throws(() => approveSubmission(args));
  }
});
test('duplicate approval cannot append the same submission twice', () => {
  const result = approveSubmission(approval());
  assert.throws(() => approveSubmission({ ...approval(), employeeCertifications: result.certifications }));
});
test('expired accepted renewal remains current without resurrecting superseded records', () => {
  const result = approveSubmission(approval());
  assert.deepEqual(selectCurrentCertifications(result.certifications, '2028-01-01'), [result.submission]);
});
test('shorter renewal cannot hide a longer accepted certificate', () => {
  const result = approveSubmission(approval());
  const longer = { ...old, expirationDate: '2029-01-01' };
  assert.ok(selectCurrentCertifications([...result.certifications, longer], '2026-11-18').includes(longer));
});
test('trusted time rejects coercion and impossible timestamps', () => {
  for (const now of [null, false, 0, '2026-02-30T00:00:00.000Z']) {
    assert.throws(() => prepareSubmission({ facts: facts(), submissionId: 'submission', input: input(), now }));
    assert.throws(() => approveSubmission({ ...approval(), now }));
  }
});
test('future renewal cannot prevent an effective renewal from superseding old history', () => {
  const result = approveSubmission(approval());
  const future = { ...result.submission, submissionId: 'future', issueDate: '2027-01-01', expirationDate: '2029-01-01' };
  assert.deepEqual(selectCurrentCertifications([...result.certifications, future], '2026-11-18'), [result.submission]);
});
test('renewal missing its issue date cannot replace a valid approved renewal', () => {
  const result = approveSubmission(approval());
  const invalid = { ...result.submission, submissionId: 'invalid', issueDate: '', expirationDate: '2029-01-01' };
  assert.deepEqual(selectCurrentCertifications([...result.certifications, invalid], '2026-11-18'), [result.submission]);
});

test('approval binds exact server-reserved owner and submission object path', () => {
  for (const path of ['quarantine/employeeCertifications/other/submission.pdf', 'quarantine/employeeCertifications/employee/other.pdf']) {
    const args = approval();
    args.submission.objectIdentity.path = path;
    args.scan.objectIdentity.path = path;
    assert.throws(() => approveSubmission(args));
  }
  const args = approval(); delete args.submission.reservedObjectPath;
  assert.throws(() => approveSubmission(args));
});
test('submission issue day uses New York civil date, not UTC rollover', () => {
  assert.throws(() => prepareSubmission({ facts: facts(), submissionId: 'submission', input: { ...input(), issueDate: '2026-11-20' }, now: '2026-11-20T00:30:00.000Z' }));
  assert.equal(prepareSubmission({ facts: facts(), submissionId: 'submission', input: { ...input(), issueDate: '2026-11-19' }, now: '2026-11-20T00:30:00.000Z' }).issueDate, '2026-11-19');
});
test('approval rejects a trusted clock preceding the saved submission', () => {
  assert.throws(() => approveSubmission({ ...approval(), now: '2026-11-17T12:00:00.000Z' }));
});