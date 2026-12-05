'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { COMPLETE, TAP_COMPLETE, classify } = require('../tools/package9-account-lifecycle-phase-classifier.js');

const pass = `${TAP_COMPLETE}\n# tests 2\n# pass 2\n# fail 0\n`;

test('Package 9 classifier accepts only an exact successful matrix record', () => {
  assert.deepEqual(classify(pass, 0), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(classify(pass, 1), { phase: 'CHILD_NONZERO', complete: true, valid: true });
});

test('Package 9 classifier fails closed for incomplete duplicated or warning evidence', () => {
  assert.equal(classify('# tests 2\n# pass 2\n# fail 0', 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${COMPLETE}\n# tests 2\n# pass 2\n# fail 0`, 0).phase, 'MATRIX_INCOMPLETE');
  assert.equal(classify(`${TAP_COMPLETE}\n# tests 2\n# pass 1\n# fail 1`, 0).phase, 'TAP_SUMMARY_MISSING');
  assert.deepEqual(classify(`${pass}${TAP_COMPLETE}\n`, 0),
    { phase: 'MALFORMED_EVIDENCE', complete: false, valid: false });
  assert.equal(classify(`Timeout after 10000ms\n${pass}`, 0).phase, 'SOURCE_LOAD_WARNING');
  assert.equal(classify(`Failed to load function definition from source\n${pass}`, 0).phase, 'SOURCE_LOAD_WARNING');
});
