'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { COMPLETE, RECOVERY_COMPLETE, TAP_COMPLETE, TAP_RECOVERY_COMPLETE, ROWS, classify } =
  require('../tools/package9-factor-transaction-phase-classifier.js');

const pass = `${TAP_COMPLETE}\n${TAP_RECOVERY_COMPLETE}\n# tests 3\n# pass 3\n# fail 0\n`;
const failed = (rows, extra = '') => `${rows.map(row => `not ok ${row.index} - ${row.title}`).join('\n')}\n` +
  `# tests 3\n# pass ${3 - rows.length}\n# fail ${rows.length}\n${extra}`;

test('Package 9 factor classifier accepts only an exact successful matrix record', () => {
  assert.deepEqual(classify(pass, 0), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(classify(pass, 1), { phase: 'CHILD_NONZERO', complete: true, valid: true });
});

test('Package 9 factor classifier fails closed for incomplete duplicated or warning evidence', () => {
  const summary = '# tests 3\n# pass 3\n# fail 0';
  assert.equal(classify(summary, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${COMPLETE}\n${TAP_RECOVERY_COMPLETE}\n${summary}`, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${TAP_COMPLETE}\n${RECOVERY_COMPLETE}\n${summary}`, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${TAP_COMPLETE}\n${summary}`, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${TAP_RECOVERY_COMPLETE}\n${summary}`, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${TAP_COMPLETE}\n${TAP_RECOVERY_COMPLETE}\n# tests 3\n# pass 2\n# fail 1`, 0).phase,
    'TAP_SUMMARY_MISSING');
  assert.deepEqual(classify(`${pass}${TAP_COMPLETE}\n`, 0),
    { phase: 'MALFORMED_EVIDENCE', complete: false, valid: false });
  assert.deepEqual(classify(`${pass}${TAP_RECOVERY_COMPLETE}\n`, 0),
    { phase: 'MALFORMED_EVIDENCE', complete: false, valid: false });
  assert.equal(classify(`Timeout after 10000ms\n${pass}`, 0).phase, 'SOURCE_LOAD_WARNING');
  assert.equal(classify(`Failed to load function definition from source\n${pass}`, 0).phase, 'SOURCE_LOAD_WARNING');
});

test('Package 9 factor classifier returns only exact count-consistent row phases', () => {
  for (const row of ROWS) {
    assert.deepEqual(classify(failed([row]), 1), { phase: row.phase, complete: false, valid: true });
  }
  assert.deepEqual(classify(failed([ROWS[0], ROWS[2]]), 1),
    { phase: 'MULTIPLE_ROWS_FAILED', complete: false, valid: true });
  assert.equal(classify(failed(ROWS), 1).phase, 'MULTIPLE_ROWS_FAILED');
  assert.equal(classify(failed([ROWS[0]]), 0).phase, 'ROW_UNDETERMINED');
  assert.equal(classify(failed([ROWS[0]]).replace('# pass 2', '# pass 1'), 1).phase, 'ROW_UNDETERMINED');
  assert.equal(classify(failed([ROWS[0]]).replace('# fail 1', '# fail 2'), 1).phase, 'ROW_UNDETERMINED');
  assert.equal(classify(`not ok 4 - unknown row\n# tests 3\n# pass 2\n# fail 1\n`, 1).phase,
    'ROW_UNDETERMINED');
  assert.equal(classify(`not ok 2 - ${ROWS[0].title}\n# tests 3\n# pass 2\n# fail 1\n`, 1).phase,
    'ROW_UNDETERMINED');
  assert.equal(classify(`${failed([ROWS[0]])}not ok 1 - ${ROWS[0].title}\n`, 1).phase,
    'MALFORMED_EVIDENCE');
  assert.equal(classify(`prefix not ok 1 - ${ROWS[0].title}\n# tests 3\n# pass 2\n# fail 1\n`, 1).phase,
    'MATRIX_INCOMPLETE');
  assert.equal(classify(`not ok 1 - ${ROWS[0].title}\n`, 1).phase, 'ROW_UNDETERMINED');
  assert.equal(classify(`${failed([ROWS[1]])}secret@example.invalid token=private`, 1).phase,
    'ROW_FACTOR_DRIFT_FAILED');
  assert.equal(classify(`Timeout after 10000ms\n${failed([ROWS[2]])}`, 1).phase, 'SOURCE_LOAD_WARNING');
});
