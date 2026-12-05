import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
for (const part of ['wrapper', 'readback', 'diagnostic-readback']) {
  test(`inventory refresh ${part} changes only the one-shot evidence path`, () => {
    const original = readFileSync(new URL(`../tools/package8-inventory-durable-v8-${part}.sh`, import.meta.url), 'utf8');
    const actual = readFileSync(new URL(`../tools/package8-inventory-refresh-${part}.sh`, import.meta.url), 'utf8');
    const oldPath = '/home/jvpanettiere/.pal-p8-inventory-evidence-v8-156decf';
    assert.equal(original.split(oldPath).length, 2);
    assert.equal(actual, original.replace(oldPath, '/home/jvpanettiere/.pal-p8-inventory-evidence-refresh-971c938'));
  });
}
