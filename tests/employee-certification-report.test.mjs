import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const policy = require('../functions/employee-certification-renewal.js');
const source = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');
const start = source.indexOf('function isArchivedRecord(');
const end = source.indexOf('exports.sendAppEmail =', start);
assert.ok(start > 0 && end > start);
const context = vm.createContext({ selectCurrentCertifications: policy.selectCurrentCertifications,
  certificationDateOnly: policy.dateOnly, cleanText: (value, max) => String(value || '').trim().slice(0, max) });
vm.runInContext(source.slice(start, end), context); // Pure actual report code, no Firebase initialization.
const old = { type: 'OSHA 10', title: 'OSHA 10', expirationDate: '2025-01-01' };
const renewal = { ...old, renewalVersion: 1, submissionId: 'renewal', issueDate: '2026-01-01', expirationDate: '2027-01-01',
  reviewStatus: 'approved', malwareScanStatus: 'clean', securityStatus: 'clean', approvedByUid: 'office', approvedAt: '2026-01-02T00:00:00.000Z', objectIdentity: {} };
function report(certs, date = '2026-11-20') { return context.buildScheduledCertWatch([{ name: 'Synthetic', certifications: certs }], date); }
test('actual weekly report ignores superseded expired cert while preserving input', () => {
  const certs = [old, renewal], before = JSON.stringify(certs);
  assert.equal(report(certs).expiredCount, 0);
  assert.equal(JSON.stringify(certs), before);
});
test('actual weekly report retains expired warning for unreviewed renewal', () => {
  assert.equal(report([old, { ...renewal, reviewStatus: 'pending' }]).expiredCount, 1);
});
test('actual weekly report later counts expired current renewal only once', () => {
  assert.equal(report([old, renewal], '2028-01-01').expiredCount, 1);
});
test('server exposes no employee upload capability or pending file URL', () => {
  assert.match(source, /certificationUpload: \{ available: false,/);
  assert.match(source, /url: acceptedCertification\(cert\) \? cleanText\(cert.url \|\| '', 700\) : ''/);
  assert.match(source, /certifications: \[\.\.\.currentCertifications,/);
});

test('legacy email-based dashboard withholds renewal metadata until strict owner read exists', () => {
  assert.match(source, /\.filter\(cert => cert && cert.renewalVersion === undefined && cert.submissionId === undefined\)/);
  assert.match(source, /selectCurrentCertifications\(certifications, localDateInTimeZone\(\)\)/);
});