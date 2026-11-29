import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
const read = name => readFileSync(new URL('../tools/' + name, import.meta.url), 'utf8');
const hash = value => createHash('sha256').update(value).digest('hex');
const rename = s => s.replaceAll('v8','v9').replaceAll('V8','V9').replaceAll('156decf','ed7ca0f');

test('v9 retains every v8 inventory query and protected-resource predicate', () => {
  const before = rename(read('package8-staging-readonly-inventory-v8.sh'));
  const after = read('package8-staging-readonly-inventory-v9.sh');
  const boundary = after.match(/\[\[ "\$proposed_sa_count" == 1 &&[^\n]+\n[^\n]+\n[^\n]+\nprintf '%s\\n' 'P8_RUNTIME_LOGGING_ONLY_PASS'/)?.[0];
  assert.ok(boundary);
  assert.equal(after.replace(boundary, '[[ "$proposed_sa_count" == 0 ]] || fail PROPOSED_SA_UNEXPECTED'), before);
});

for (const suffix of ['wrapper','readback','diagnostic-readback']) {
  test(`v9 ${suffix} preserves durable capture and cleanup behavior`, () => {
    let expected = rename(read(`package8-inventory-durable-v8-${suffix}.sh`));
    for (const name of ['package8-staging-readonly-inventory','package8-inventory-output-parser','package8-inventory-diagnostic-protocol']) {
      expected = expected.replaceAll(hash(read(name + '-v8.sh')), hash(read(name + '-v9.sh')));
    }
    expected = expected.replace("SOURCE_SIZE='64927'", `SOURCE_SIZE='${Buffer.byteLength(read('package8-staging-readonly-inventory-v9.sh'))}'`);
    assert.equal(read(`package8-inventory-durable-v9-${suffix}.sh`), expected);
  });
}

test('v9 diagnostic protocol is version-only and all six scripts parse', () => {
  assert.equal(read('package8-inventory-diagnostic-protocol-v9.sh'), rename(read('package8-inventory-diagnostic-protocol-v8.sh')));
  for (const name of ['package8-staging-readonly-inventory-v9.sh','package8-inventory-output-parser-v9.sh',
    'package8-inventory-diagnostic-protocol-v9.sh', ...['wrapper','readback','diagnostic-readback'].map(s => `package8-inventory-durable-v9-${s}.sh`)]) {
    const result = spawnSync('C:/Program Files/Git/bin/bash.exe', ['-n'], { input: read(name), encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  }
});
