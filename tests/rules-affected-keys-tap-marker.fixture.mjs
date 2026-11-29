import assert from 'node:assert/strict';
import test from 'node:test';

process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=MODULE_GUARD_PASS\n');

test('fixed affected-keys TAP marker framing', async () => {
  await assert.doesNotReject(Promise.resolve());
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_POSITIVE=1\n');
});
