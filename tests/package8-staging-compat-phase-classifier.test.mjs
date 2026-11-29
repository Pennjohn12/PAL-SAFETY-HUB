import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { MARKERS, classify } = require('../tools/package8-staging-compat-phase-classifier.js');
const tap = values => values.map(value => `# P8_COMPAT ${value}`).join('\n');

test('complete compatibility markers pass only with child exit zero', () => {
  assert.deepEqual(classify(tap(MARKERS), 0), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(classify(tap(MARKERS), 1), { phase: 'OVERALL_SIX_TESTS', complete: true, valid: true });
});

test('every exact prefix maps to a fixed compatibility phase', () => {
  const phases = ['INITIALIZATION','INITIALIZATION','REGISTRATION','SELF_READS','PROJECT_UID','DENIED_STATES','RESERVED_DENIALS','MANIFEST','CLEANUP'];
  for (let length = 0; length < MARKERS.length; length += 1)
    assert.deepEqual(classify(tap(MARKERS.slice(0, length)), 1), { phase: phases[length], complete: false, valid: true });
});

test('lookalikes duplicate unknown out-of-order and sensitive text fail closed', () => {
  for (const text of [
    `P8_COMPAT ${MARKERS[0]}`,
    tap([MARKERS[0], MARKERS[0]]),
    tap(['UNKNOWN']),
    tap([MARKERS[1], MARKERS[0]]),
    '# P8_COMPAT token=user@example.invalid path=C:\\sensitive',
  ]) assert.deepEqual(classify(text, 0), { phase: 'PHASE_UNDETERMINED', complete: false, valid: false });
});
