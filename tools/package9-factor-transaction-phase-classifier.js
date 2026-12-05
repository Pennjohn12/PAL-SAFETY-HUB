'use strict';

const fs = require('node:fs');

const COMPLETE = 'PAL_PACKAGE9_FACTOR_TRANSACTION_MATRIX_COMPLETE';
const RECOVERY_COMPLETE = 'PAL_PACKAGE9_RECOVERY_TRANSACTION_MATRIX_COMPLETE';
const TAP_COMPLETE = `# ${COMPLETE}`;
const TAP_RECOVERY_COMPLETE = `# ${RECOVERY_COMPLETE}`;
const ROWS = Object.freeze([
  Object.freeze({ index: 1, title: 'actual factor adapter uses atomic CAS and exact ambiguous stage/completion replay',
    phase: 'ROW_FACTOR_CAS_FAILED' }),
  Object.freeze({ index: 2, title: 'actual factor adapter keeps recovery drift corruption and abort rows fail closed',
    phase: 'ROW_FACTOR_DRIFT_FAILED' }),
  Object.freeze({ index: 3, title: 'actual recovery adapter atomically claims proof and resumes partial reset',
    phase: 'ROW_RECOVERY_FAILED' })
]);
const Q_COMPLETE = 'PAL_PACKAGE9_RECOVERY_DELIVERY_MATRIX_COMPLETE';
const Q_TAP_COMPLETE = `# ${Q_COMPLETE}`;
const Q_TITLE = 'Q real Firestore K/L/M/N/P consolidated matrix (prepared; emulator unrun)';

function classify(text, exitCode) {
  const value = String(text);
  const lines = value.split(/\r?\n/);
  const markerCounts = {
    factor: lines.filter(line => line === TAP_COMPLETE).length,
    recovery: lines.filter(line => line === TAP_RECOVERY_COMPLETE).length
  };
  const sourceLoadFailure = /Failed to load function definition from source|Timeout after/i.test(value);
  const summaryLines = {
    tests: lines.filter(line => /^# tests \d+$/.test(line)),
    pass: lines.filter(line => /^# pass \d+$/.test(line)),
    fail: lines.filter(line => /^# fail \d+$/.test(line))
  };
  const summary = Object.fromEntries(Object.entries(summaryLines).map(([name, found]) =>
    [name, found.length === 1 ? Number(found[0].split(' ').at(-1)) : null]));
  const notOk = lines.filter(line => /^not ok \d+ - /.test(line));
  const exactFailureLines = new Map(ROWS.map(row => [`not ok ${row.index} - ${row.title}`, row]));
  const recognized = notOk.map(line => exactFailureLines.get(line)).filter(Boolean);
  const unknownFailure = notOk.length !== recognized.length;
  const duplicateFailure = recognized.some((row, index) =>
    recognized.findIndex(other => other.index === row.index) !== index);
  if (sourceLoadFailure) return Object.freeze({ phase: 'SOURCE_LOAD_WARNING', complete: false, valid: true });
  if (Object.values(markerCounts).some(count => count > 1) ||
      Object.values(summaryLines).some(found => found.length > 1) || duplicateFailure) {
    return Object.freeze({ phase: 'MALFORMED_EVIDENCE', complete: false, valid: false });
  }
  if (unknownFailure) return Object.freeze({ phase: 'ROW_UNDETERMINED', complete: false, valid: false });
  const hasSummary = Object.values(summaryLines).every(found => found.length === 1);
  if (recognized.length > 0 && hasSummary && Number(exitCode) !== 0
      && summary.tests === 3 && summary.fail === recognized.length
      && summary.pass === 3 - recognized.length) {
    return Object.freeze({ phase: recognized.length === 1 ? recognized[0].phase : 'MULTIPLE_ROWS_FAILED',
      complete: false, valid: true });
  }
  if (recognized.length > 0) return Object.freeze({ phase: 'ROW_UNDETERMINED', complete: false, valid: false });
  const exactSummary = hasSummary && summary.tests === 3 && summary.pass === 3 && summary.fail === 0;
  const complete = markerCounts.factor === 1 && markerCounts.recovery === 1 && exactSummary;
  if (Number(exitCode) === 0 && complete) return Object.freeze({ phase: 'PASS', complete: true, valid: true });
  if (markerCounts.factor !== 1 || markerCounts.recovery !== 1) {
    return Object.freeze({ phase: 'MATRIX_INCOMPLETE', complete: false, valid: true });
  }
  if (!exactSummary) return Object.freeze({ phase: 'TAP_SUMMARY_MISSING', complete: false, valid: true });
  return Object.freeze({ phase: 'CHILD_NONZERO', complete, valid: true });
}

function classifyRecoveryDelivery(text, exitCode) {
  const lines = String(text).split(/\r?\n/);
  const marker = lines.filter(line => line === Q_TAP_COMPLETE);
  const markerMentions = lines.filter(line => line.includes(Q_COMPLETE));
  const counts = Object.fromEntries(['tests', 'pass', 'fail', 'skipped'].map(name => {
    const matches = lines.filter(line => new RegExp(`^# ${name} \\d+$`).test(line));
    return [name, matches.length === 1 ? Number(matches[0].split(' ').at(-1)) : null];
  }));
  const summaryCount = name => lines.filter(line => new RegExp(`^# ${name} \\d+$`).test(line)).length;
  const notOk = lines.filter(line => /^not ok \d+ - /.test(line));
  const ok = lines.filter(line => /^ok \d+ - /.test(line));
  const sourceLoadFailure = /Failed to load function definition from source|Timeout after/i.test(String(text));
  const output = (phase, complete, valid) => Object.freeze({ phase, complete, valid });
  if (sourceLoadFailure) return output('Q_SOURCE_LOAD_WARNING', false, true);
  if (markerMentions.length > 1 || (markerMentions.length === 1 && marker.length !== 1)
      || ['tests', 'pass', 'fail', 'skipped'].some(name => summaryCount(name) > 1)
      || notOk.length > 1 || ok.length > 1) return output('Q_MALFORMED_EVIDENCE', false, false);
  if (marker.length !== 1 || Object.values(counts).some(value => value === null)) {
    return output('Q_MATRIX_INCOMPLETE', false, true);
  }
  const exactPass = counts.tests === 1 && counts.pass === 1 && counts.fail === 0 && counts.skipped === 0
    && notOk.length === 0 && ok.length === 1 && ok[0] === `ok 1 - ${Q_TITLE}`;
  if (exactPass) return Number(exitCode) === 0 ? output('PASS', true, true) : output('Q_CHILD_NONZERO', true, true);
  const exactFailure = counts.tests === 1 && counts.pass === 0 && counts.fail === 1 && counts.skipped === 0
    && ok.length === 0 && notOk.length === 1 && notOk[0] === `not ok 1 - ${Q_TITLE}` && Number(exitCode) !== 0;
  if (exactFailure) return output('Q_ROW_FAILED', false, true);
  if (counts.skipped !== 0) return output('Q_SKIPPED', false, true);
  return output('Q_MALFORMED_EVIDENCE', false, false);
}

if (require.main === module) {
  const qMode = process.argv.length === 6 && process.argv[5] === 'recovery-delivery';
  if ((!qMode && process.argv.length !== 5) || !/^-?\d+$/.test(process.argv[2])) process.exit(64);
  let text;
  try {
    text = fs.readFileSync(process.argv[3], 'utf8') + '\n' + fs.readFileSync(process.argv[4], 'utf8');
  } catch { process.exit(65); }
  const result = qMode ? classifyRecoveryDelivery(text, Number(process.argv[2]))
    : classify(text, Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete ? 1 : 0};VALID=${result.valid ? 1 : 0}\n`);
}

module.exports = { COMPLETE, RECOVERY_COMPLETE, TAP_COMPLETE, TAP_RECOVERY_COMPLETE, ROWS, classify,
  Q_COMPLETE, Q_TAP_COMPLETE, Q_TITLE, classifyRecoveryDelivery };
