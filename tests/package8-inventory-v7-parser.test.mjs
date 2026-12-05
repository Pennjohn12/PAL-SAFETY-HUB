import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo = path.resolve(import.meta.dirname, '..');
const bash = 'C:/Program Files/Git/bin/bash.exe';
const parser = path.join(repo, 'tools/package8-inventory-output-parser-v7.sh');
const wrapper = readFileSync(path.join(repo, 'tools/package8-inventory-evidence-wrapper.sh'), 'utf8');
const readback = readFileSync(path.join(repo, 'tools/package8-inventory-evidence-readback.sh'), 'utf8');
function shellPath(value) { return value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`); }
const labels = [
  'APIS','BILLING','FUNCTIONS','P6_CVD_SCHEDULER','P6_EVENTARC','P6_IAM','P6_RUN',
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
    'P6_NAMED_RESOURCES_PRESENT','P6_SCANNER_REVISION_TRAFFIC_PASS','P6_CVD_SCHEDULER_ENABLED','P6_EVENTARC_DESTINATION_PASS',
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


test('v7 parser accepts exact renamed sorted manifest and enabled CVD marker',()=>{
  const r=run(validLines()); assert.equal(r.status,0); assert.equal(r.stdout,'P8_INVENTORY_PARSE_PASS\n'); assert.equal(r.stderr,'');
});
test('v7 parser rejects old ambiguous scheduler marker and extra output',()=>{
  for(const lines of [validLines().map(s=>s.replace('P6_CVD_SCHEDULER_ENABLED','P6_SCHEDULER_PAUSED')),[...validLines(),'secret@example.invalid']]) {
    const r=run(lines); assert.equal(r.status,1); assert.equal(r.stdout,'P8_INVENTORY_PARSE_FAIL\n'); assert.equal(r.stderr,'');
  }
});