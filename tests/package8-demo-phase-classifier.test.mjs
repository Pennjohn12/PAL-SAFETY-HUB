import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { MARKERS, classify } = require('../tools/package8-demo-phase-classifier.js');
const text = count => MARKERS.slice(0, count).map(marker => `# P8_PHASE ${marker}`).join('\n');

test('phase classifier maps exact TAP prefixes to fixed phases', () => {
  assert.equal(classify('', 1).phase, 'CLI_BEFORE_TESTS');
  assert.equal(classify(text(1), 1).phase, 'DIRECT_EXPORTS');
  assert.equal(classify(text(4), 1).phase, 'RULES_INITIALIZATION');
  assert.equal(classify(text(6), 1).phase, 'RULES_DENIAL_MATRIX');
  assert.equal(classify(text(10), 1).phase, 'MANIFEST');
  assert.equal(classify(text(11), 1).phase, 'CLEANUP');
});

test('complete ordered markers pass only with exit zero', () => {
  assert.deepEqual(classify(text(MARKERS.length), 0), { phase: 'PASS', complete: true, valid: true });
  assert.deepEqual(classify(text(MARKERS.length), 1), { phase: 'OVERALL_SIX_TESTS', complete: true, valid: true });
});

test('independent discovery and rules sequences may arrive in either file order', () => {
  const reversed = [...MARKERS.slice(4), ...MARKERS.slice(0, 4)].map(marker => `# P8_PHASE ${marker}`).join('\n');
  assert.deepEqual(classify(reversed, 0), { phase: 'PASS', complete: true, valid: true });
});

test('pinned TAP reporter frames marker as exact diagnostic line', () => {
  const fixture = new URL('./package8-phase-reporter-fixture.mjs', import.meta.url);
  const childEnv = { ...process.env };
  delete childEnv.NODE_TEST_CONTEXT;
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', fileURLToPath(fixture)], {
    encoding: 'utf8',
    env: childEnv,
  });
  assert.equal(run.status, 0);
  assert.match(run.stdout, /^# P8_PHASE DISCOVERY_GUARD\r?$/m);
});

test('malformed duplicate out-of-order and impossible markers fail undetermined', () => {
  for (const value of [`${text(2)}\n# P8_PHASE DIRECT_EXPORTS`, `# P8_PHASE DIRECT_EXPORTS`,
    `${text(MARKERS.length)}\n# P8_PHASE EXTRA`, `# P8_PHASE DISCOVERY_GUARD\n# P8_PHASE ACTOR_ADMIN`]) {
    assert.deepEqual(classify(value, 1), { phase: 'PHASE_UNDETERMINED', complete: false, valid: false });
  }
  for (const lookalike of [' # P8_PHASE DISCOVERY_GUARD', 'prefix # P8_PHASE DISCOVERY_GUARD']) {
    assert.equal(classify(lookalike, 1).phase, 'CLI_BEFORE_TESTS');
  }
});

test('arbitrary sensitive-looking text never changes or appears in classification', () => {
  const result = classify(`${text(4)}\n# uid=user email=x@example.invalid token=secret /users/x`, 1);
  assert.equal(result.phase, 'RULES_INITIALIZATION');
  assert.doesNotMatch(JSON.stringify(result), /uid|email|token|users|example/i);
});

test('classifier CLI maps argument and input-read failures to fixed exit codes', () => {
  const classifier = fileURLToPath(new URL('../tools/package8-demo-phase-classifier.js', import.meta.url));
  const childEnv = { ...process.env };
  delete childEnv.NODE_TEST_CONTEXT;
  const argumentsFailure = spawnSync(process.execPath, [classifier], { encoding: 'utf8', env: childEnv });
  assert.equal(argumentsFailure.status, 64);
  assert.equal(argumentsFailure.stdout, '');
  assert.equal(argumentsFailure.stderr, '');
  const inputFailure = spawnSync(process.execPath, [classifier, '1', 'missing-one', 'missing-two'], {
    encoding: 'utf8',
    env: childEnv,
  });
  assert.equal(inputFailure.status, 65);
  assert.equal(inputFailure.stdout, '');
  assert.equal(inputFailure.stderr, '');
});
