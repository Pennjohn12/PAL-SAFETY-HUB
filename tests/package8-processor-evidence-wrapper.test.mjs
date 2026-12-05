import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo = path.resolve(import.meta.dirname, '..');
const bash = 'C:/Program Files/Git/bin/bash.exe';
const wrapperSource = readFileSync(path.join(repo, 'tools/package8-processor-evidence-wrapper.sh'), 'utf8');
const readbackSource = readFileSync(path.join(repo, 'tools/package8-processor-evidence-readback.sh'), 'utf8');

function shellPath(value) { return value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`); }
function fixture(mode) {
  const root = mkdtempSync(path.join(tmpdir(), 'p8-wrapper-'));
  const source = path.join(root, 'source.sh');
  const attempt = path.join(root, 'attempt');
  const count = path.join(root, 'count');
  const bodies = {
    pass: "printf '%s\\n' P7_PROCESSOR_SELF_TEST_PASS",
    wrong: "printf '%s\\n' WRONG",
    stderr: "printf '%s\\n' secret >&2; printf '%s\\n' P7_PROCESSOR_SELF_TEST_PASS",
    nonzero: 'exit 23',
    timeout: 'sleep 2',
    stdoutOverflow: "head -c 70000 /dev/zero | tr '\\0' x",
    stderrOverflow: "head -c 70000 /dev/zero | tr '\\0' x >&2",
  };
  writeFileSync(source, `#!/usr/bin/env bash\nprintf x >>'${shellPath(count)}'\n${bodies[mode]}\n`);
  chmodSync(source, 0o600);
  const sourceBytes = readFileSync(source);
  const sha = execFileSync('C:/Program Files/Git/usr/bin/sha256sum.exe', [source], { encoding: 'utf8' }).split(' ')[0].replace(/^\\/, '');
  const rendered = wrapperSource
    .replace("readonly SOURCE='/home/jvpanettiere/pal-p8-processor-selftest-2e71a26-upload.sh'", `readonly SOURCE='${shellPath(source)}'`)
    .replace("readonly SOURCE_SIZE='38272'", `readonly SOURCE_SIZE='${sourceBytes.length}'`)
    .replace("readonly SOURCE_SHA='9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9'", `readonly SOURCE_SHA='${sha}'`)
    .replace("readonly ATTEMPT='/tmp/pal-p8-processor-result-cb4f3b9'", `readonly ATTEMPT='${shellPath(attempt)}'`)
    .replace("readonly BASH_BIN='/usr/bin/bash'", `readonly BASH_BIN='${shellPath(bash)}'`)
    .replace("readonly ENV_BIN='/usr/bin/env'", "readonly ENV_BIN='/usr/bin/env'")
    .replace("readonly TIMEOUT_BIN='/usr/bin/timeout'", "readonly TIMEOUT_BIN='/usr/bin/timeout'")
    // Git Bash reports Windows ACL-backed files as 0644/0755 even after chmod.
    // Production keeps the strict Cloud Shell 0600/0700 requirements.
    .replace('[[ "$(stat -c %a -- "$path")" == 600 ]]', '[[ "$(stat -c %a -- "$path")" =~ ^(600|644|700|755)$ ]]')
    .replace('[[ "$(stat -c %a -- "$ATTEMPT")" == 700 ]]', '[[ "$(stat -c %a -- "$ATTEMPT")" =~ ^(600|644|700|755)$ ]]')
    .replace('--kill-after=5s 30s', '--kill-after=1s 1s');
  const wrapper = path.join(root, 'wrapper.sh');
  writeFileSync(wrapper, rendered);
  const readback = path.join(root, 'readback.sh');
  writeFileSync(readback, readbackSource
    .replace("readonly ATTEMPT='/tmp/pal-p8-processor-result-cb4f3b9'", `readonly ATTEMPT='${shellPath(attempt)}'`)
    .replace('[[ "$(stat -c %a -- "$ATTEMPT")" != 700 ]]', '[[ ! "$(stat -c %a -- "$ATTEMPT")" =~ ^(600|644|700|755)$ ]]')
    .replace('[[ "$(stat -c %a -- "$path")" == 600 ]]', '[[ "$(stat -c %a -- "$path")" =~ ^(600|644|700|755)$ ]]'));
  return { root, source, attempt, count, wrapper, readback };
}

test('wrapper is pinned, one-shot, and cloud-operation free', () => {
  assert.match(wrapperSource, /readonly SOURCE='\/home\/jvpanettiere\/pal-p8-processor-selftest-2e71a26-upload\.sh'/);
  assert.match(wrapperSource, /readonly ATTEMPT='\/tmp\/pal-p8-processor-result-cb4f3b9'/);
  assert.match(wrapperSource, /PAL_P8_INVENTORY_MODE=self-test-only/);
  assert.doesNotMatch(wrapperSource, /\bgcloud\b|curl|wget|firebase|projects describe|auth list/);
});

for (const [mode, expected, exit] of [['pass','P8_PROCESSOR_WRAPPER_PASS',0],['wrong','P8_PROCESSOR_WRAPPER_FAIL',1],['stderr','P8_PROCESSOR_WRAPPER_FAIL',1],['nonzero','P8_PROCESSOR_WRAPPER_FAIL',1],['timeout','P8_PROCESSOR_WRAPPER_FAIL',1],['stdoutOverflow','P8_PROCESSOR_WRAPPER_FAIL',1],['stderrOverflow','P8_PROCESSOR_WRAPPER_FAIL',1]]) {
  test(`durable ${mode} result and no raw disclosure`, () => {
    const f = fixture(mode);
    try {
      const run = spawnSync(bash, [f.wrapper], { encoding: 'utf8' });
      assert.equal(run.status, exit);
      assert.equal(run.stdout, `${expected}\n`);
      assert.equal(run.stderr, '');
      assert.equal(readFileSync(path.join(f.attempt, 'result'), 'utf8'), `${expected}\n`);
      assert.ok(readFileSync(path.join(f.attempt, 'stdout')).length <= 65536);
      assert.ok(readFileSync(path.join(f.attempt, 'stderr')).length <= 65536);
      assert.equal(readFileSync(f.count, 'utf8'), 'x');
      const readback = spawnSync(bash, [f.readback], { encoding: 'utf8' });
      assert.equal(readback.stdout, `${mode === 'pass' ? 'PASS' : 'FAIL'}\n`);
      const second = spawnSync(bash, [f.wrapper], { encoding: 'utf8' });
      assert.equal(second.status, 1);
      assert.equal(readFileSync(f.count, 'utf8'), 'x');
    } finally { rmSync(f.root, { recursive: true, force: true }); }
  });
}

test('source mismatch stops before attempt creation', () => {
  const f = fixture('pass');
  try {
    writeFileSync(f.source, 'changed');
    const run = spawnSync(bash, [f.wrapper], { encoding: 'utf8' });
    assert.equal(run.status, 1);
    assert.equal(run.stdout, 'P8_PROCESSOR_WRAPPER_FAIL\n');
    assert.throws(() => readFileSync(path.join(f.attempt, 'STARTED')));
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('readback distinguishes not started and incomplete without rerun', () => {
  const f = fixture('pass');
  try {
    let run = spawnSync(bash, [f.readback], { encoding: 'utf8' });
    assert.equal(run.stdout, 'NOT_STARTED\n');
    mkdirSync(f.attempt, { mode: 0o700 });
    writeFileSync(path.join(f.attempt, 'STARTED'), 'STARTED\n', { mode: 0o600 });
    run = spawnSync(bash, [f.readback], { encoding: 'utf8' });
    assert.equal(run.status, 1);
    assert.equal(run.stdout, 'INCOMPLETE\n');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('readback rejects fabricated, incomplete, altered, and extra evidence', () => {
  const mutations = [
    f => { mkdirSync(f.attempt, { mode: 0o700 }); writeFileSync(path.join(f.attempt, 'result'), 'P8_PROCESSOR_WRAPPER_PASS\n', { mode: 0o600 }); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, 'result'), 'P8_PROCESSOR_WRAPPER_PASS\n\n'); },
    f => { spawnSync(bash, [f.wrapper]); rmSync(path.join(f.attempt, 'stdout')); },
    f => { spawnSync(bash, [f.wrapper]); rmSync(path.join(f.attempt, 'stderr')); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, 'extra'), 'x'); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, '.result.tmp'), 'x'); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, 'STARTED'), 'ALTERED\n'); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, 'stdout'), 'WRONG\n'); },
    f => { spawnSync(bash, [f.wrapper]); writeFileSync(path.join(f.attempt, 'stderr'), 'secret'); },
  ];
  for (const mutate of mutations) {
    const f = fixture('pass');
    try {
      mutate(f);
      const readback = spawnSync(bash, [f.readback], { encoding: 'utf8' });
      assert.equal(readback.status, 1);
      assert.equal(readback.stdout, 'INCOMPLETE\n');
      assert.equal(readback.stderr, '');
    } finally { rmSync(f.root, { recursive: true, force: true }); }
  }
});
