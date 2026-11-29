'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Q_TAP_COMPLETE, Q_TITLE, classifyRecoveryDelivery } =
  require('../tools/package9-factor-transaction-phase-classifier.js');

const summary = (pass, fail, skipped) => `# tests 1\n# pass ${pass}\n# fail ${fail}\n# skipped ${skipped}\n`;
const success = `ok 1 - ${Q_TITLE}\n${Q_TAP_COMPLETE}\n${summary(1, 0, 0)}`;
const result = (text, exit = 0) => classifyRecoveryDelivery(text, exit);

test('Q classifier requires one anchored completion and exact non-skipped TAP totals with child zero', () => {
  assert.deepEqual(result(success), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(result(success, 1), { phase: 'Q_CHILD_NONZERO', complete: true, valid: true });
  assert.equal(result(success.replace('# skipped 0\n', '')).phase, 'Q_MATRIX_INCOMPLETE');
  assert.equal(result(success.replace(Q_TAP_COMPLETE, `prefix ${Q_TAP_COMPLETE}`)).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(success.replace('# pass 1', '# pass 0')).phase, 'Q_MALFORMED_EVIDENCE');
});

test('Q classifier rejects skipped failed duplicated and malformed evidence', () => {
  const skipped = `ok 1 - ${Q_TITLE} # SKIP\n${Q_TAP_COMPLETE}\n${summary(0, 0, 1)}`;
  assert.equal(result(skipped).phase, 'Q_SKIPPED');
  const failed = `not ok 1 - ${Q_TITLE}\n${Q_TAP_COMPLETE}\n${summary(0, 1, 0)}`;
  assert.deepEqual(result(failed, 1), { phase: 'Q_ROW_FAILED', complete: false, valid: true });
  assert.equal(result(failed, 0).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(`${success}${Q_TAP_COMPLETE}\n`).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(`${success}# tests 1\n`).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(`ok 2 - unexpected\n${success}`).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(failed.replace(Q_TITLE, 'unknown row'), 1).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(success.replace('# tests 1', '# tests 2')).phase, 'Q_MALFORMED_EVIDENCE');
  assert.equal(result(`Failed to load function definition from source\n${success}`).phase, 'Q_SOURCE_LOAD_WARNING');
});

test('Q classifier returns fixed diagnostic categories without sensitive input', () => {
  const secret = 'secret@example.invalid token=private-provider-value';
  const classified = result(`${secret}\n${success}`);
  assert.deepEqual(classified, { phase: 'PASS', complete: true, valid: true });
  assert.equal(JSON.stringify(classified).includes(secret), false);
  assert.equal(JSON.stringify(result(`${secret}\nnot ok 1 - unknown\n${Q_TAP_COMPLETE}\n${summary(0, 1, 0)}`, 1)).includes(secret), false);
});
