import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const script = readFileSync(new URL('../tools/package8-staging-readonly-inventory.sh', import.meta.url), 'utf8');

function exactFunction(name) {
  const match = script.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'));
  assert.ok(match, `missing ${name}`);
  return match[0];
}

function runCanonicalizeFixture(inputText) {
  const root = mkdtempSync(join(tmpdir(), 'pal-p8-canonicalize-'));
  const input = join(root, 'input.json');
  writeFileSync(input, inputText, 'utf8');
  const bash = 'C:/Program Files/Git/bin/bash.exe';
  const fixture = [
    'set -euo pipefail',
    'exec 2>/dev/null',
    `INVENTORY_ROOT='${root.replaceAll('\\', '/')}'`,
    `jq() {
      local last="${'${!#}'}"
      if grep -q malformed "$last"; then return 4; fi
      if [[ "${'$1'}" == -S ]]; then printf '%s\\n' '[{"id":"b"},{"id":"a"}]'; return 0; fi
      if [[ "${'$1'}" == -e && "${'$2'}" == . ]]; then return 0; fi
      printf '%s\\n' 2
    }`,
    exactFunction('fail'), exactFunction('hash_file'), exactFunction('json_ok'),
    exactFunction('jq_capture'), exactFunction('uint_capture'), exactFunction('hash_capture'),
    exactFunction('manifest_add'), exactFunction('canonicalize'),
    `canonicalize TINY '${input.replaceAll('\\', '/')}' 'map({id})'`,
    "printf '%s\\n' CANONICALIZE_FIXTURE_PASS",
  ].join('\n');
  try {
    return { result: spawnSync(bash, ['-c', fixture], { encoding: 'utf8' }), root };
  } catch (error) {
    rmSync(root, { recursive: true, force: true });
    throw error;
  }
}

function runProcessorGateFixture(body) {
  const bash = 'C:/Program Files/Git/bin/bash.exe';
  const fixture = [
    'set -Eeuo pipefail',
    'exec 2>/dev/null',
    `p7_processor_self_test() { ${body}; }`,
    exactFunction('run_p7_processor_gate'),
    'if ! run_p7_processor_gate; then exit 1; fi',
  ].join('\n');
  return spawnSync(bash, ['-c', fixture], { encoding: 'utf8' });
}

function mergeRegionalFixtures(central, east) {
  const combined = [...central, ...east].map(item => {
    const region = item?.metadata?.labels?.['cloud.googleapis.com/location'] ?? item?.region ?? '';
    const name = item?.metadata?.name ?? item?.name ?? '';
    assert.ok(region && name, 'malformed regional item');
    return { item, key: `${region}\u0000${name}` };
  }).sort((a, b) => a.key.localeCompare(b.key));
  assert.equal(new Set(combined.map(entry => entry.key)).size, combined.length, 'duplicate regional item');
  return combined.map(entry => entry.item);
}

test('pins literal projects, account, root, and exact Package 8 surface', () => {
  for (const value of [
    "STAGING_PROJECT='pal-safety-hub-staging'",
    "PRODUCTION_PROJECT='pal-safety-hub'",
    "EXPECTED_ACCOUNT='jvpanettiere@gmail.com'",
    "INVENTORY_ROOT='/tmp/pal-p8-readonly-inventory-2fe973c'",
    'createemployeelinkpendingv1', 'approveemployeelinkv1', 'revokeemployeelinkv1',
    'relinkemployeeidentityv1', 'resumemyemployeelinkoperationv1',
    'getmylinkedemployeecenterv2', 'submitlinkedemployeefieldformv2',
    'assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1',
    'getMyPendingAccountOperationV1',
  ]) assert.ok(script.includes(value), value);
  assert.match(script, /umask 077/);
  assert.match(script, /trap cleanup EXIT/);
  assert.match(script, /trap 'exit 130' INT/);
});

test('contains only allowlisted gcloud metadata verbs', () => {
  const commands = [...script.matchAll(/\bgcloud\s+([^\n]+)/g)].map((m) => m[1]);
  assert.ok(commands.length >= 15);
  const allowed = /^(?:auth list|config get-value project|projects describe|functions (?:list|describe)|run services (?:list|describe|get-iam-policy)|run revisions list|scheduler jobs describe|eventarc triggers describe|projects get-iam-policy|services list|artifacts repositories list|billing projects describe|iam service-accounts (?:list|describe|keys list|get-iam-policy))\b/;
  for (const command of commands) assert.match(command.trim(), allowed, command);
  for (const command of commands) {
    const beforeRedirect = command.split(/\s(?:>|2>)/, 1)[0];
    assert.doesNotMatch(beforeRedirect, /(?:;|&&|\|\||`|\$\()/, command);
  }
});

test('rejects mutation, credentials, application data, and raw evidence disclosure', () => {
  const forbidden = [
    'add-iam-policy-binding', 'remove-iam-policy-binding', 'set-iam-policy',
    ' functions deploy', ' run deploy', ' set-traffic', ' services enable', ' services disable',
    ' auth users', ' firestore documents', ' firestore export', ' storage ls', ' storage cp',
    'print-access-token', 'impersonate-service-account', ' keys create', 'curl ', 'wget ',
    'identity platform configs describe', 'https://identitytoolkit.googleapis.com', 'admin/v2/projects/',
    'fetch(', 'access-token',
    'firebase deploy', 'firebase login', 'cat "$INVENTORY_ROOT',
  ];
  for (const token of forbidden) assert.equal(script.includes(token), false, token);
  assert.match(script, /RULE_SOURCE_INVENTORY_INCOMPLETE_NO_TOKEN/);
  assert.match(script, /AUTH_CONFIG_INVENTORY_INCOMPLETE_REQUIRES_SEPARATE_GET_BOUNDARY/);
  assert.match(script, /^exec 2>\/dev\/null$/m);
  assert.doesNotMatch(script, /local[^\n]*output=[^\n]*\$\{label\}/);
});

test('exact canonicalize helper runs under set -u with zero terminal stderr', () => {
  const valid = runCanonicalizeFixture('[{"id":"b"},{"id":"a"}]');
  try {
    assert.equal(valid.result.status, 0);
    assert.equal(valid.result.stderr, '');
    assert.equal(valid.result.stdout, 'CANONICALIZE_FIXTURE_PASS\n');
    assert.equal(readFileSync(join(valid.root, 'canonical-TINY.json'), 'utf8'), '[{"id":"b"},{"id":"a"}]\n');
    assert.match(readFileSync(join(valid.root, 'manifest.unsorted'), 'utf8'), /^TINY\|[0-9a-f]{64}\|2\|PRESENT\n$/);
  } finally {
    rmSync(valid.root, { recursive: true, force: true });
  }

  const malformed = runCanonicalizeFixture('{malformed');
  try {
    assert.equal(malformed.result.status, 1);
    assert.equal(malformed.result.stderr, '');
    assert.equal(malformed.result.stdout, 'INVENTORY_FAIL_CANONICAL\n');
  } finally {
    rmSync(malformed.root, { recursive: true, force: true });
  }
});

test('normalizes to hashes/counts and validates literal cleanup', () => {
  assert.match(script, /jq -S/);
  assert.match(script, /INVENTORY_MANIFEST_SHA/);
  assert.match(script, /INVENTORY_MANIFEST_ENTRIES/);
  assert.match(script, /P8_STAGING_SERVICE_COUNT/);
  assert.match(script, /P8_PRODUCTION_SERVICE_COUNT/);
  assert.match(script, /P7_OBSERVED_SERVICE_COUNT/);
  assert.match(script, /P7_OBSERVED_REVISION_COUNT/);
  assert.match(script, /P6_SCANNER_REVISION_TRAFFIC_PASS/);
  assert.match(script, /P6_SCHEDULER_PAUSED/);
  assert.match(script, /P6_EVENTARC_DESTINATION_PASS/);
  assert.match(script, /REQUIRED_API_ENABLED_COUNT/);
  assert.match(script, /PROJECT_IAM_MEMBER_COUNT/);
  assert.match(script, /PROJECT_IAM_SHA/);
  assert.match(script, /P7_SERVICE_IAM_AGGREGATE_SHA/);
  assert.match(script, /P6_SERVICE_IAM_SHA/);
  assert.match(script, /PROPOSED_SA_USER_KEY_COUNT/);
  assert.match(script, /DEPLOYER_PROJECT_LEVEL_ACTAS_BINDING_COUNT/);
  assert.match(script, /DEPLOYER_PROJECT_LEVEL_TOKEN_CREATOR_BINDING_COUNT/);
  assert.match(script, /REPOSITORY_COUNT/);
  assert.match(script, /REPOSITORY_STATE_SHA/);
  assert.match(script, /REQUIRED_API_STATE_SHA/);
  assert.match(script, /BILLING_ENABLED/);
  assert.match(script, /COST_USAGE_INVENTORY_INCOMPLETE_NO_BILLING_REPORT/);
  assert.match(script, /realpath -e -- "\$INVENTORY_ROOT"/);
  assert.match(script, /stat -c %u -- "\$INVENTORY_ROOT"/);
  assert.match(script, /rm -rf -- "\$INVENTORY_ROOT"/);
  assert.match(script, /INVENTORY_CLEANUP_PASS/);
  assert.match(script, /cmp -s "\$INVENTORY_ROOT\/expected-labels\.txt" "\$INVENTORY_ROOT\/manifest-labels\.txt"/);
  assert.match(script, /INVENTORY_ENTRY_%s_SHA=%s COUNT=%s STATE=%s/);
});

test('post-read processors are fixed-wrapped and have a stage-aware fallback', () => {
  for (const stage of ['SA_COUNT', 'P8_COUNTS', 'P7_BINDING', 'P6_BINDING', 'API_CHECKS', 'IAM_COUNTS', 'MANIFEST', 'FINAL_OUTPUT']) {
    assert.ok(script.includes(`processing_stage=${stage}`), stage);
  }
  assert.match(script, /trap internal_error ERR/);
  assert.match(script, /^set -Eeuo pipefail$/m);
  assert.match(script, /INVENTORY_FAIL_INTERNAL_\$\{processing_stage\}/);
  assert.equal((script.match(/\$\(jq\b/g) ?? []).length, 2, 'jq substitution is confined to jq_capture and the pre-cloud self-test capture');
  assert.match(exactFunction('p7_selftest_value'), /value="\$\(jq/);
  assert.equal((script.match(/\$\(sha256sum\b/g) ?? []).length, 0);
  assert.equal((script.match(/\$\(hash_file\b/g) ?? []).length, 1, 'hash substitution is confined to hash_capture');
  assert.doesNotMatch(script, /\$\(jq[^\n]*\)\s*\+\s*\$\(jq/);
  for (const helper of ['jq_capture', 'uint_capture', 'hash_capture']) assert.match(script, new RegExp(`${helper}\\(\\)`));
  assert.match(script, /validate_hash_lines P7_IAM_AGGREGATE[^\n]* 4/);
  assert.match(script, /validate_hash_lines P7_BINDING_AGGREGATE[^\n]* 8/);
  assert.match(script, /internal_error\(\)[\s\S]*exit 1/);
});

test('every queried category contributes bounded canonical evidence', () => {
  for (const label of [
    'FUNCTIONS', 'RUN_SERVICES', 'RUN_REVISIONS', 'PROJECT_IAM', 'APIS',
    'REPOSITORIES', 'BILLING', 'SA_LIST', 'PROD_FUNCTIONS', 'PROD_RUN',
    'P6_RUN', 'P6_IAM', 'P6_SCHEDULER', 'P6_EVENTARC',
  ]) assert.match(script, new RegExp(`canonicalize ${label}\\b`), label);
  assert.doesNotMatch(script, /canonicalize AUTH_CONFIG\b/);
  assert.match(script, /canonicalize "P7_IAM_\$\{service\^\^\}"/);
  assert.match(script, /canonicalize PROPOSED_SA_KEYS/);
  assert.match(script, /LC_ALL=C sort "\$INVENTORY_ROOT\/manifest\.unsorted"/);
  assert.doesNotMatch(script, /printf[^\n]*(?:billingAccountName|authorizedDomains|serviceAccountEmail)/);
});

test('binds Package 7 active traffic and exact Package 6 trigger metadata', () => {
  for (const value of [
    'pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com',
    'assignuserrolev1-00004-qec', 'disableuseraccountv1-00004-qic',
    'reenableuseraccountv1-00004-xiz', 'getmypendingaccountoperationv1-00004-yel',
    'account-admin-v1', 'nodejs22', 'latestReadyRevisionName',
    'pal-safety-hub-staging-clamav-unscanned',
    'google.cloud.storage.object.v1.finalized',
    'pal-staging-malware-scanner@pal-safety-hub-staging.iam.gserviceaccount.com',
  ]) assert.ok(script.includes(value), value);
  assert.match(script, /P7_ACTIVE_BINDING_DRIFT/);
  assert.match(script, /P7_ACTIVE_BINDING_AGGREGATE_SHA/);
  assert.match(script, /\.percent \/\/ 0\) == 100/);
});

test('Package 7 processors have exact labels, schemas, names, and a pre-cloud self-test', () => {
  for (const label of [
    'P7_FUNCTION_LIST_PROCESS', 'P7_FUNCTION_DESCRIBE_PROCESS',
    'P7_RUN_SERVICE_PROCESS', 'P7_REVISION_LIST_PROCESS',
  ]) assert.ok(script.includes(label), label);
  for (const drift of [
    'P7_SERVICE_DRIFT', 'P7_FUNCTION_DRIFT',
    'P7_ACTIVE_BINDING_DRIFT', 'P7_REVISION_DRIFT',
  ]) assert.ok(script.includes(drift), drift);
  assert.match(script, /function_name="projects\/\$\{STAGING_PROJECT\}\/locations\/\$\{REGION_CENTRAL\}\/functions\/\$\{function_id\}"/);
  const block = script.slice(script.indexOf('processing_stage=P7_BINDING'), script.indexOf('processing_stage=P6_BINDING'));
  assert.doesNotMatch(block, /endswith|ascii_downcase/);
  assert.match(block, /P7_FUNCTION_LIST_FILTER/);
  assert.match(block, /P7_FUNCTION_DESCRIBE_FILTER/);
  assert.match(block, /P7_RUN_SERVICE_FILTER/);
  assert.match(block, /P7_REVISION_LIST_FILTER/);
  assert.match(script, /\$positive_traffic == \[\{revisionName:\$revision,percent:100\}\]/);
  assert.match(script, /all\(\.status\.traffic\[\];[\s\S]*\.percent >= 0 and \.percent <= 100/);
  assert.match(exactFunction('p7_selftest_value'), /fail "\$\{label\}_PROCESS"/);
  for (const label of ['REVISION_SUCCESS', 'REVISION_DUPLICATE', 'REVISION_CASE']) {
    assert.match(script, new RegExp(`P7_SELFTEST_${label}[^\\n]*"\\$revision" "\\$service" "\\$revision"`));
  }
  for (const label of [
    'P7_SELFTEST_FUNCTION_LIST_SUCCESS_EXPECT',
    'P7_SELFTEST_FUNCTION_DESCRIBE_SUCCESS_EXPECT',
    'P7_SELFTEST_RUN_SUCCESS_EXPECT',
    'P7_SELFTEST_RUN_ZERO_HISTORY_EXPECT', 'P7_SELFTEST_RUN_SERVICE_EXPECT',
    'P7_SELFTEST_RUN_REVISION_EXPECT', 'P7_SELFTEST_RUN_DUPLICATE_100_EXPECT',
    'P7_SELFTEST_RUN_MULTI_TRAFFIC_EXPECT', 'P7_SELFTEST_RUN_PERCENT_STRING',
    'P7_SELFTEST_RUN_PERCENT_NULL', 'P7_SELFTEST_RUN_PERCENT_NEGATIVE',
    'P7_SELFTEST_RUN_PERCENT_RANGE', 'P7_SELFTEST_RUN_REVISION_NAME',
    'P7_SELFTEST_RUN_TRAFFIC_ARRAY', 'P7_SELFTEST_RUN_STATUS_OBJECT',
    'P7_SELFTEST_REVISION_SUCCESS_EXPECT',
  ]) assert.ok(script.includes(label), label);
  assert.match(script, /type != "array"/);
  assert.match(script, /type != "object"/);
  assert.match(script, /P7_PROCESSOR_SELF_TEST_PASS/);
  assert.ok(script.indexOf('p7_processor_self_test\n') < script.indexOf('gcloud auth list'));

  const functionName = 'projects/pal-safety-hub-staging/locations/us-central1/functions/assignUserRoleV1';
  const goodFunction = { name: functionName, state: 'ACTIVE', buildConfig: { runtime: 'nodejs22' }, labels: { 'deployment-codebase': 'account-admin-v1' }, serviceConfig: { serviceAccountEmail: 'pal-staging-account-admin@pal-safety-hub-staging.iam.gserviceaccount.com' } };
  const goodRun = { metadata: { name: 'assignuserrolev1' }, status: { latestReadyRevisionName: 'assignuserrolev1-00004-qec', traffic: [{ revisionName: 'assignuserrolev1-00004-qec', percent: 100 }] } };
  assert.equal([goodFunction].filter(item => item.name === functionName).length, 1);
  assert.equal([goodFunction, goodFunction].filter(item => item.name === functionName).length, 2);
  assert.notEqual(goodFunction.name, functionName.toLowerCase());
  assert.equal(goodRun.status.latestReadyRevisionName, 'assignuserrolev1-00004-qec');
  assert.notEqual({ ...goodRun, status: { ...goodRun.status, latestReadyRevisionName: 'assignuserrolev1-00005-bad' } }.status.latestReadyRevisionName, 'assignuserrolev1-00004-qec');
  for (const malformed of [null, [], { name: 7 }, { ...goodFunction, state: 7 }]) assert.notDeepEqual(malformed, goodFunction);
});

test('strict self-test-only mode exits before private root and cloud commands', () => {
  assert.match(script, /readonly INVENTORY_MODE="\$\{PAL_P8_INVENTORY_MODE-\}"/);
  assert.match(script, /self-test-only\|inventory/);
  assert.match(script, /INVENTORY_FAIL_MODE/);
  const selfTestCall = script.indexOf('if ! run_p7_processor_gate; then exit 1; fi');
  const modeExit = script.indexOf('[[ "$INVENTORY_MODE" != self-test-only ]] || exit 0');
  const rootCreate = script.indexOf('mkdir -m 700 -- "$INVENTORY_ROOT"');
  const firstCloudRead = script.indexOf('gcloud auth list');
  assert.ok(selfTestCall >= 0 && selfTestCall < modeExit);
  assert.ok(modeExit < rootCreate && rootCreate < firstCloudRead);
  assert.match(exactFunction('cleanup'), /\[\[ "\$INVENTORY_MODE" == self-test-only \]\] \|\| printf/);
});

test('processor gate emits only one exact bounded result', () => {
  const cases = [
    [`printf '%s\\n' P7_PROCESSOR_SELF_TEST_PASS; return 0`, 0, 'P7_PROCESSOR_SELF_TEST_PASS\n'],
    [`printf '%s\\n' INVENTORY_FAIL_P7_SELFTEST_RUN_SUCCESS_EXPECT; return 1`, 1, 'INVENTORY_FAIL_P7_SELFTEST_RUN_SUCCESS_EXPECT\n'],
    [`printf '%s\\n' 'sensitive@example.invalid /tmp/private'; return 1`, 1, 'INVENTORY_FAIL_P7_SELFTEST_RESULT\n'],
    [`printf '%s\\n' P7_PROCESSOR_SELF_TEST_PASS P7_PROCESSOR_SELF_TEST_PASS; return 0`, 1, 'INVENTORY_FAIL_P7_SELFTEST_RESULT\n'],
    [`return 3`, 1, 'INVENTORY_FAIL_P7_SELFTEST_RESULT\n'],
  ];
  for (const [body, status, stdout] of cases) {
    const result = runProcessorGateFixture(body);
    assert.equal(result.status, status);
    assert.equal(result.stdout, stdout);
    assert.equal(result.stderr, '');
  }
  assert.match(exactFunction('run_p7_processor_gate'), /\^INVENTORY_FAIL_P7_SELFTEST_\[A-Z0-9_\]\+\$/);
});

test('maps exact Function IDs one-to-one onto lowercase Run services and revisions', () => {
  const functions = ['assignUserRoleV1', 'disableUserAccountV1', 'reenableUserAccountV1', 'getMyPendingAccountOperationV1'];
  const services = ['assignuserrolev1', 'disableuseraccountv1', 'reenableuseraccountv1', 'getmypendingaccountoperationv1'];
  const revisions = ['assignuserrolev1-00004-qec', 'disableuseraccountv1-00004-qic', 'reenableuseraccountv1-00004-xiz', 'getmypendingaccountoperationv1-00004-yel'];
  assert.equal(functions.length, services.length);
  assert.equal(services.length, revisions.length);
  for (let index = 0; index < functions.length; index += 1) {
    assert.equal(functions[index].toLowerCase(), services[index]);
    assert.ok(revisions[index].startsWith(`${services[index]}-00004-`));
  }
  assert.match(script, /P7_FUNCTION_IDS\[@\].*P7_RUN_SERVICES\[@\].*P7_REVISIONS\[@\]/s);
  assert.match(script, /INVENTORY_FAIL_P7_MAPPING/);
  const describeLine = script.split('\n').find(line => line.includes('gcloud functions describe'));
  assert.ok(describeLine);
  assert.match(describeLine, /gcloud functions describe "\$function_id"/);
  assert.doesNotMatch(describeLine, /describe "\$service"/);
  for (const command of ['gcloud run services describe "$service"', 'gcloud run services get-iam-policy "$service"']) assert.ok(script.includes(command));
});

test('queries Cloud Run through exact singular regions and validates deterministic merges', () => {
  assert.doesNotMatch(script, /gcloud run (?:services|revisions) list[^\n]*--regions=/);
  const runListLines = script.split('\n').filter(line => /gcloud run (?:services|revisions) list/.test(line));
  assert.equal(runListLines.length, 6);
  assert.equal(runListLines.filter(line => /--region="\$REGION_CENTRAL"/.test(line)).length, 3);
  assert.equal(runListLines.filter(line => /--region="\$REGION_EAST"/.test(line)).length, 3);
  assert.match(script, /merge_regional_arrays RUN_SERVICES .*run-services-central\.json.*run-services-east\.json.*run-services\.json/);
  assert.match(script, /merge_regional_arrays RUN_REVISIONS .*run-revisions-central\.json.*run-revisions-east\.json.*run-revisions\.json/);
  assert.match(script, /merge_regional_arrays PROD_RUN .*production-run-central\.json.*production-run-east\.json.*production-run\.json/);
  assert.match(script, /group_by\(\[\(\.metadata\.labels/);
  assert.match(script, /fail "\$\{label\}_DUPLICATE"/);
  assert.match(script, /jq -s 'add \| sort_by/);
  const east = { metadata: { name: 'scanner', labels: { 'cloud.googleapis.com/location': 'us-east1' } } };
  const central = { metadata: { name: 'callable', labels: { 'cloud.googleapis.com/location': 'us-central1' } } };
  assert.deepEqual(mergeRegionalFixtures([central], [east]), [central, east]);
  assert.throws(() => mergeRegionalFixtures([central], [structuredClone(central)]), /duplicate regional item/);
  assert.throws(() => mergeRegionalFixtures([{ metadata: { name: '' } }], []), /malformed regional item/);
});
