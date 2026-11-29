'use strict';

const fs = require('node:fs');

const MARKERS = Object.freeze(['RULES_GUARD', 'RULES_INITIALIZED', 'ACTOR_ANONYMOUS', 'ACTOR_EMPLOYEE',
  'ACTOR_OFFICE', 'ACTOR_ADMIN', 'MANIFEST', 'CLEANUP']);
const FAILURES = Object.freeze(['RULES_INITIALIZATION', 'RULES_INITIALIZATION', 'RULES_DENIAL_MATRIX',
  'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'MANIFEST', 'CLEANUP']);

function classify(text, exitCode) {
  const lines = String(text).split(/\r?\n/);
  const lookalike = lines.some(line => line.includes('P8_PHASE ') && !line.startsWith('# P8_PHASE '));
  const found = lines
    .filter(line => line.startsWith('# P8_PHASE '))
    .map(line => line.slice('# P8_PHASE '.length));
  const valid = !lookalike && new Set(found).size === found.length &&
    found.every((value, index) => value === MARKERS[index]);
  if (!valid) return Object.freeze({ phase: 'PHASE_UNDETERMINED', complete: false, valid: false });
  const complete = found.length === MARKERS.length;
  if (Number(exitCode) === 0 && complete) return Object.freeze({ phase: 'PASS', complete: true, valid: true });
  if (!complete) return Object.freeze({ phase: FAILURES[found.length], complete: false, valid: true });
  return Object.freeze({ phase: 'OVERALL_FIVE_TESTS', complete: true, valid: true });
}

if (require.main === module) {
  if (process.argv.length !== 5 || !/^-?\d+$/.test(process.argv[2])) process.exit(64);
  let text;
  try {
    text = fs.readFileSync(process.argv[3], 'utf8') + '\n' + fs.readFileSync(process.argv[4], 'utf8');
  } catch { process.exit(65); }
  let result;
  try { result = classify(text, Number(process.argv[2])); } catch { process.exit(66); }
  try {
    process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete ? 1 : 0};VALID=${result.valid ? 1 : 0}\n`);
  } catch { process.exit(67); }
}

module.exports = { MARKERS, classify };
