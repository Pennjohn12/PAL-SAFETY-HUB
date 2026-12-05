'use strict';

const fs = require('node:fs');

const COMPLETE = 'PAL_PACKAGE9_ACCOUNT_LIFECYCLE_MATRIX_COMPLETE';
const TAP_COMPLETE = `# ${COMPLETE}`;

function classify(text, exitCode) {
  const value = String(text);
  const markerCount = value.split(/\r?\n/).filter(line => line.trim() === TAP_COMPLETE).length;
  const sourceLoadFailure = /Failed to load function definition from source|Timeout after/i.test(value);
  const summaries = {
    tests: (value.match(/^# tests 2\s*$/gm) || []).length,
    pass: (value.match(/^# pass 2\s*$/gm) || []).length,
    fail: (value.match(/^# fail 0\s*$/gm) || []).length
  };
  const exactSummary = summaries.tests === 1 && summaries.pass === 1 && summaries.fail === 1;
  if (sourceLoadFailure) return Object.freeze({ phase: 'SOURCE_LOAD_WARNING', complete: false, valid: true });
  if (markerCount > 1 || Object.values(summaries).some(count => count > 1)) {
    return Object.freeze({ phase: 'MALFORMED_EVIDENCE', complete: false, valid: false });
  }
  const complete = markerCount === 1 && exactSummary;
  if (Number(exitCode) === 0 && complete) return Object.freeze({ phase: 'PASS', complete: true, valid: true });
  if (markerCount === 0) return Object.freeze({ phase: 'MATRIX_INCOMPLETE', complete: false, valid: true });
  if (!exactSummary) return Object.freeze({ phase: 'TAP_SUMMARY_MISSING', complete: false, valid: true });
  return Object.freeze({ phase: 'CHILD_NONZERO', complete, valid: true });
}

if (require.main === module) {
  if (process.argv.length !== 5 || !/^-?\d+$/.test(process.argv[2])) process.exit(64);
  let text;
  try {
    text = fs.readFileSync(process.argv[3], 'utf8') + '\n' + fs.readFileSync(process.argv[4], 'utf8');
  } catch { process.exit(65); }
  const result = classify(text, Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete ? 1 : 0};VALID=${result.valid ? 1 : 0}\n`);
}

module.exports = { COMPLETE, TAP_COMPLETE, classify };
