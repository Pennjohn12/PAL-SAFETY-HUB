'use strict';

const fs = require('node:fs');

const DISCOVERY = Object.freeze(['DISCOVERY_GUARD', 'DIRECT_EXPORTS', 'FUNCTIONS_POLLING', 'FUNCTIONS_ENDPOINTS']);
const RULES = Object.freeze(['RULES_GUARD', 'RULES_INITIALIZED', 'ACTOR_ANONYMOUS', 'ACTOR_EMPLOYEE', 'ACTOR_OFFICE',
  'ACTOR_ADMIN', 'MANIFEST', 'CLEANUP']);
const MARKERS = Object.freeze([...DISCOVERY, ...RULES]);
const discoveryFailure = Object.freeze(['CLI_BEFORE_TESTS', 'DIRECT_EXPORTS', 'FUNCTION_ENDPOINTS', 'FUNCTION_ENDPOINTS']);
const rulesFailure = Object.freeze(['RULES_INITIALIZATION', 'RULES_INITIALIZATION', 'RULES_DENIAL_MATRIX',
  'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'MANIFEST', 'CLEANUP']);

function classify(text, exitCode) {
  const found = String(text).split(/\r?\n/).filter(line => line.startsWith('# P8_PHASE '))
    .map(line => line.slice('# P8_PHASE '.length));
  const duplicates = new Set(found).size !== found.length;
  const discovered = found.filter(value => DISCOVERY.includes(value));
  const ruled = found.filter(value => RULES.includes(value));
  const unknown = found.some(value => !MARKERS.includes(value));
  const discoveryPrefix = discovered.every((value, index) => value === DISCOVERY[index]);
  const rulesPrefix = ruled.every((value, index) => value === RULES[index]);
  if (unknown || duplicates || !discoveryPrefix || !rulesPrefix) {
    return Object.freeze({ phase: 'PHASE_UNDETERMINED', complete: false, valid: false });
  }
  const complete = discovered.length === DISCOVERY.length && ruled.length === RULES.length;
  if (Number(exitCode) === 0 && complete) return Object.freeze({ phase: 'PASS', complete: true, valid: true });
  if (discovered.length < DISCOVERY.length) return Object.freeze({ phase: discoveryFailure[discovered.length], complete, valid: true });
  if (ruled.length < RULES.length) return Object.freeze({ phase: rulesFailure[ruled.length], complete, valid: true });
  return Object.freeze({ phase: 'OVERALL_SIX_TESTS', complete, valid: true });
}

if (require.main === module) {
  if (process.argv.length !== 5 || !/^-?\d+$/.test(process.argv[2])) process.exit(64); // ARGUMENTS
  let text;
  try {
    text = fs.readFileSync(process.argv[3], 'utf8') + '\n' + fs.readFileSync(process.argv[4], 'utf8');
  } catch {
    process.exit(65); // INPUT_READ
  }
  let result;
  try {
    result = classify(text, Number(process.argv[2]));
  } catch {
    process.exit(66); // CLASSIFY
  }
  try {
    process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete ? 1 : 0};VALID=${result.valid ? 1 : 0}\n`);
  } catch {
    process.exit(67); // OUTPUT_WRITE
  }
}

module.exports = { MARKERS, classify };
