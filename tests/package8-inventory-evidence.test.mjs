import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo = path.resolve(import.meta.dirname, '..');
const bash = 'C:/Program Files/Git/bin/bash.exe';
const parser = path.join(repo, 'tools/package8-inventory-output-parser.sh');
const wrapper = readFileSync(path.join(repo, 'tools/package8-inventory-evidence-wrapper.sh'), 'utf8');
const readback = readFileSync(path.join(repo, 'tools/package8-inventory-evidence-readback.sh'), 'utf8');
function shellPath(value) { return value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`); }
const labels = [
  'APIS','BILLING','FUNCTIONS','P6_EVENTARC','P6_IAM','P6_RUN','P6_SCHEDULER',
  'P7_FUNCTION_ASSIGNUSERROLEV1','P7_FUNCTION_DISABLEUSERACCOUNTV1','P7_FUNCTION_GETMYPENDINGACCOUNTOPERATIONV1','P7_FUNCTION_REENABLEUSERACCOUNTV1',
  'P7_IAM_ASSIGNUSERROLEV1','P7_IAM_DISABLEUSERACCOUNTV1','P7_IAM_GETMYPENDINGACCOUNTOPERATIONV1','P7_IAM_REENABLEUSERACCOUNTV1',
  'P7_RUN_ASSIGNUSERROLEV1','P7_RUN_DISABLEUSERACCOUNTV1','P7_RUN_GETMYPENDINGACCOUNTOPERATIONV1','P7_RUN_REENABLEUSERACCOUNTV1',
  'PROD_FUNCTIONS','PROD_RUN','PROJECT_IAM','REPOSITORIES','RUN_REVISIONS','RUN_SERVICES','SA_LIST',
];
const h = 'a'.repeat(64);
function validLines() {
  const manifest = labels.map(label => `${label}|${h}|1|PRESENT`).join('\n') + '\n';
  const manifestHash = createHash('sha256').update(manifest).digest('hex');
  return [
    'P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS','PROPOSED_SA_ABSENT',
    `INVENTORY_MANIFEST_SHA=${manifestHash}`,'INVENTORY_MANIFEST_ENTRIES=26',
    ...labels.map(label => `INVENTORY_ENTRY_${label}_SHA=${h} COUNT=1 STATE=PRESENT`),
    ...['STAGING_FUNCTIONS_SHA','STAGING_RUN_SERVICES_SHA','STAGING_RUN_REVISIONS_SHA','PRODUCTION_FUNCTIONS_SHA','PRODUCTION_RUN_SERVICES_SHA'].map(x => `${x}=${h}`),
    'P8_STAGING_SERVICE_COUNT=0','P8_PRODUCTION_SERVICE_COUNT=0','P7_OBSERVED_SERVICE_COUNT=4','P7_OBSERVED_REVISION_COUNT=4',`P7_ACTIVE_BINDING_AGGREGATE_SHA=${h}`,
    'P6_NAMED_RESOURCES_PRESENT','P6_SCANNER_REVISION_TRAFFIC_PASS','P6_SCHEDULER_PAUSED','P6_EVENTARC_DESTINATION_PASS',
    'REQUIRED_API_ENABLED_COUNT=11','PROJECT_IAM_MEMBER_COUNT=1',`PROJECT_IAM_SHA=${h}`,'P7_SERVICE_IAM_MEMBER_COUNT=1',`P7_SERVICE_IAM_AGGREGATE_SHA=${h}`,'P6_SERVICE_IAM_MEMBER_COUNT=1',`P6_SERVICE_IAM_SHA=${h}`,'PROPOSED_SA_USER_KEY_COUNT=0','PROPOSED_SA_IAM_MEMBER_COUNT=0','PROPOSED_SA_PROJECT_ROLE_COUNT=0','DEPLOYER_PROJECT_LEVEL_ACTAS_BINDING_COUNT=0','DEPLOYER_PROJECT_LEVEL_TOKEN_CREATOR_BINDING_COUNT=0','REPOSITORY_COUNT=1',`REPOSITORY_STATE_SHA=${h}`,`REQUIRED_API_STATE_SHA=${h}`,
    'BILLING_ENABLED=TRUE',`BILLING_BINDING_SHA=${h}`,'COST_USAGE_INVENTORY_INCOMPLETE_NO_BILLING_REPORT','RULE_SOURCE_INVENTORY_INCOMPLETE_NO_TOKEN','HOSTING_BYTE_INVENTORY_INCOMPLETE_NO_FIREBASE_API','AUTH_CONFIG_INVENTORY_INCOMPLETE_REQUIRES_SEPARATE_GET_BOUNDARY','READONLY_INVENTORY_PASS','INVENTORY_CLEANUP_PASS',
  ];
}
function run(lines) {
  const root = mkdtempSync(path.join(tmpdir(), 'p8-parser-'));
  const file = path.join(root, 'out');
  try {
    writeFileSync(file, lines.join('\n') + '\n'); chmodSync(file, 0o600);
    return spawnSync(bash, [shellPath(parser), shellPath(file)], { encoding: 'utf8' });
  } finally { rmSync(root, { recursive: true, force: true }); }
}

function evidenceFixture(mode) {
  const root = mkdtempSync(path.join(tmpdir(), 'p8-inventory-wrapper-'));
  const source = path.join(root, 'source.sh');
  const output = path.join(root, 'inventory.out');
  const parserCopy = path.join(root, 'parser.sh');
  const attempt = path.join(root, 'attempt');
  const count = path.join(root, 'count');
  writeFileSync(output, validLines().join('\n') + '\n');
  const body = {
    pass: `cat '${shellPath(output)}'`,
    stderr: `cat '${shellPath(output)}'; printf secret >&2`,
    nonzero: 'exit 23',
    timeout: 'sleep 2',
    overflow: "head -c 70000 /dev/zero | tr '\\0' x",
  }[mode];
  writeFileSync(source, `#!/usr/bin/env bash\nprintf x >>'${shellPath(count)}'\n${body}\n`);
  writeFileSync(parserCopy, readFileSync(parser));
  chmodSync(source, 0o600); chmodSync(parserCopy, 0o600);
  const sourceSha = createHash('sha256').update(readFileSync(source)).digest('hex');
  const parserSha = createHash('sha256').update(readFileSync(parserCopy)).digest('hex');
  const renderedWrapper = wrapper
    .replace("readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'", `readonly SOURCE='${shellPath(source)}'`)
    .replace("readonly SOURCE_SIZE='38272'", `readonly SOURCE_SIZE='${readFileSync(source).length}'`)
    .replace(/readonly SOURCE_SHA='[0-9a-f]+'/, `readonly SOURCE_SHA='${sourceSha}'`)
    .replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'", `readonly PARSER='${shellPath(parserCopy)}'`)
    .replace(/readonly PARSER_SHA='[0-9a-f]+'/, `readonly PARSER_SHA='${parserSha}'`)
    .replace("readonly ATTEMPT='/tmp/pal-p8-inventory-result-1f549e7'", `readonly ATTEMPT='${shellPath(attempt)}'`)
    .replaceAll('== 600', '=~ ^(600|644|700|755)$')
    .replaceAll('== 700', '=~ ^(600|644|700|755)$')
    .replace('--kill-after=10s 300s', '--kill-after=1s 1s');
  const renderedReadback = readback
    .replace("readonly ATTEMPT='/tmp/pal-p8-inventory-result-1f549e7'", `readonly ATTEMPT='${shellPath(attempt)}'`)
    .replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'", `readonly PARSER='${shellPath(parserCopy)}'`)
    .replace(/readonly PARSER_SHA='[0-9a-f]+'/, `readonly PARSER_SHA='${parserSha}'`)
    .replace('"$(stat -c %u:%a -- "$ATTEMPT")" == "$(id -u):700"', '1 -eq 1')
    .replace('"$(stat -c %u:%a -- "$PARSER")" == "$(id -u):600"', '1 -eq 1')
    .replace('"$(stat -c %u:%a -- "$f")" == "$(id -u):600"', '1 -eq 1');
  const wrapperFile = path.join(root, 'wrapper.sh'); const readbackFile = path.join(root, 'readback.sh');
  writeFileSync(wrapperFile, renderedWrapper); writeFileSync(readbackFile, renderedReadback);
  return { root, wrapperFile, readbackFile, count, attempt };
}

test('valid complete inventory schema passes', () => {
  const r = run(validLines());
  assert.equal(r.status, 0); assert.equal(r.stdout, 'P8_INVENTORY_PARSE_PASS\n'); assert.equal(r.stderr, '');
});

test('missing duplicate extra malformed and sensitive lines fail closed', () => {
  const base = validLines();
  const cases = [
    base.slice(1), [...base, 'secret@example.com'], [base[0], base[0], ...base.slice(1)],
    base.map(x => x.startsWith('INVENTORY_MANIFEST_SHA=') ? 'INVENTORY_MANIFEST_SHA=bad' : x),
    base.map(x => x === 'P8_STAGING_SERVICE_COUNT=0' ? 'P8_STAGING_SERVICE_COUNT=1' : x),
    base.map(x => x.includes('STATE=PRESENT') ? x.replace('STATE=PRESENT','STATE=UNKNOWN') : x),
  ];
  for (const lines of cases) {
    const r = run(lines); assert.equal(r.status, 1); assert.equal(r.stdout, 'P8_INVENTORY_PARSE_FAIL\n'); assert.equal(r.stderr, ''); assert.doesNotMatch(r.stdout, /secret|@/);
  }
});

test('wrapper and readback are one-shot, bounded, inventory-only, and cloud-mutation free', () => {
  assert.match(wrapper, /PAL_P8_INVENTORY_MODE=inventory/);
  assert.match(wrapper, /readonly ATTEMPT='\/tmp\/pal-p8-inventory-result-1f549e7'/);
  assert.match(wrapper, /head -c \$\(\(LIMIT \+ 1\)\)/);
  assert.match(wrapper, /--kill-after=10s 300s/);
  assert.match(wrapper, /P8_INVENTORY_WRAPPER_PASS/);
  assert.match(readback, /P8_INVENTORY_PARSE_PASS/);
  assert.match(readback, /printf '%s\\n' PASS/);
  for (const source of [wrapper, readback]) assert.doesNotMatch(source, /gcloud|firebase|curl|wget|add-iam|remove-iam|deploy|create user|delete user|access-token|impersonate/);
});

for (const mode of ['pass','stderr','nonzero','timeout','overflow']) test(`durable ${mode} inventory outcome is bounded and one-shot`, () => {
  const f = evidenceFixture(mode);
  try {
    const first = spawnSync(bash, [shellPath(f.wrapperFile)], { encoding: 'utf8' });
    assert.equal(first.stderr, '');
    assert.equal(first.stdout, mode === 'pass' ? 'P8_INVENTORY_WRAPPER_PASS\n' : 'P8_INVENTORY_WRAPPER_FAIL\n');
    const rb = spawnSync(bash, [shellPath(f.readbackFile)], { encoding: 'utf8' });
    assert.equal(rb.stderr, '');
    assert.equal(rb.stdout, mode === 'pass' ? `PASS\n${validLines().join('\n')}\n` : 'FAIL\n');
    assert.ok(readFileSync(path.join(f.attempt, 'stdout')).length <= 65536);
    assert.ok(readFileSync(path.join(f.attempt, 'stderr')).length <= 65536);
    const second = spawnSync(bash, [shellPath(f.wrapperFile)], { encoding: 'utf8' });
    assert.equal(second.status, 1);
    assert.equal(readFileSync(f.count, 'utf8'), 'x');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});
