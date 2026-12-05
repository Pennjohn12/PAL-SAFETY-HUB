import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
const read = name => readFileSync(new URL('../tools/' + name, import.meta.url), 'utf8');
const hash = value => createHash('sha256').update(value).digest('hex');
const rename = s => s.replaceAll('v9','v10').replaceAll('V9','V10').replaceAll('ed7ca0f','5521415');
const bash = 'C:/Program Files/Git/bin/bash.exe';
const source = read('package8-staging-readonly-inventory-v10.sh');
const sortLine = source.split('\n').find(l => l.startsWith('LC_ALL=C sort ') && l.includes('/manifest.unsorted'));
const sortCommand = sortLine.split(' "$INVENTORY_ROOT/manifest.unsorted"')[0];
function sorted(input, command = sortCommand) {
  const result = spawnSync(bash, ['-c', command], { input, encoding:'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}
const labels = read('package8-inventory-output-parser-v10.sh').match(/readonly -a labels=\(\n([\s\S]*?)\n\)/)[1].trim().split(/\s+/);
const entries = list => list.map(l => `${l}|${'a'.repeat(64)}|1|PRESENT\n`).join('');
const strip = text => text.trim().split('\n').map(l => l.split('|')[0]);

test('reproduces v9 prefix-label mismatch and v10 fixes all 29 entries', () => {
  assert.equal(labels.length, 29);
  assert.notDeepEqual(strip(sorted(entries(labels), 'LC_ALL=C sort')), labels);
  assert.deepEqual(strip(sorted(entries([...labels].reverse()))), labels);
});
test('missing, duplicate, and unexpected labels still fail exact comparison', () => {
  for (const bad of [labels.slice(1), [...labels, labels[0]], [...labels.slice(1), 'UNEXPECTED']]) {
    assert.notDeepEqual(strip(sorted(entries(bad))), labels);
  }
});
test('old 26-label absent-SA manifest ordering is unchanged', () => {
  const old = labels.filter(l => !l.startsWith('PROPOSED_SA'));
  assert.equal(old.length, 26);
  assert.equal(sorted(entries(old)), sorted(entries(old), 'LC_ALL=C sort'));
});
test('source changes only version paths and sorting by label field', () => {
  const before = rename(read('package8-staging-readonly-inventory-v9.sh'));
  assert.equal(source, before.replace('LC_ALL=C sort "$INVENTORY_ROOT/manifest.unsorted"', 'LC_ALL=C sort -t\'|\' -k1,1 "$INVENTORY_ROOT/manifest.unsorted"'));
});
for (const suffix of ['wrapper','readback','diagnostic-readback']) {
  test(`v10 ${suffix} changes only paths, hashes, source size and version`, () => {
    let expected = rename(read(`package8-inventory-durable-v9-${suffix}.sh`));
    for (const name of ['package8-staging-readonly-inventory','package8-inventory-output-parser','package8-inventory-diagnostic-protocol']) {
      expected = expected.replaceAll(hash(read(name + '-v9.sh')), hash(read(name + '-v10.sh')));
    }
    expected = expected.replace("SOURCE_SIZE='65510'", `SOURCE_SIZE='${Buffer.byteLength(source)}'`);
    assert.equal(read(`package8-inventory-durable-v10-${suffix}.sh`), expected);
  });
}
test('parser unchanged, diagnostic version only, six scripts parse', () => {
  assert.equal(read('package8-inventory-output-parser-v10.sh'),read('package8-inventory-output-parser-v9.sh'));
  assert.equal(read('package8-inventory-diagnostic-protocol-v10.sh'),rename(read('package8-inventory-diagnostic-protocol-v9.sh')));
  for (const n of ['package8-staging-readonly-inventory-v10.sh','package8-inventory-output-parser-v10.sh','package8-inventory-diagnostic-protocol-v10.sh',...['wrapper','readback','diagnostic-readback'].map(s=>`package8-inventory-durable-v10-${s}.sh`)]) {
    const result=spawnSync(bash,['-n'],{input:read(n),encoding:'utf8'});
    assert.equal(result.status,0,result.stderr);
  }
});
