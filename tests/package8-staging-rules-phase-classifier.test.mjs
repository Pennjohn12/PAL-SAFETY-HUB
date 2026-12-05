import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { MARKERS, classify } = require('../tools/package8-staging-rules-phase-classifier.js');
const tap = values => values.map(value => `# P8_PHASE ${value}`).join('\n');

test('complete rules-only TAP sequence passes only with child exit zero', () => {
  assert.deepEqual(classify(tap(MARKERS), 0), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(classify(tap(MARKERS), 23), { phase: 'OVERALL_FIVE_TESTS', complete: true, valid: true });
});

test('every valid prefix maps to one fixed bounded phase', () => {
  const expected = ['RULES_INITIALIZATION', 'RULES_INITIALIZATION', 'RULES_DENIAL_MATRIX',
    'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'RULES_DENIAL_MATRIX', 'MANIFEST', 'CLEANUP'];
  for (let length = 0; length < MARKERS.length; length++) {
    assert.deepEqual(classify(tap(MARKERS.slice(0, length)), 1),
      { phase: expected[length], complete: false, valid: true });
  }
});

test('lookalikes duplicates unknown and out-of-order markers fail closed', () => {
  for (const input of [` P8_PHASE ${MARKERS[0]}`, `# P8_PHASE ${MARKERS[0]} extra`,
    tap([MARKERS[0], MARKERS[0]]), tap([MARKERS[1], MARKERS[0]]), '# P8_PHASE UNKNOWN']) {
    assert.deepEqual(classify(input, 0), { phase: 'PHASE_UNDETERMINED', complete: false, valid: false });
  }
});

test('surrounding diagnostics including sensitive-looking text are ignored', () => {
  const text = `token=do-not-copy\n${tap(MARKERS)}\nemail=synthetic@example.invalid`;
  assert.deepEqual(classify(text, 0), { phase: 'PASS', complete: true, valid: true });
});
