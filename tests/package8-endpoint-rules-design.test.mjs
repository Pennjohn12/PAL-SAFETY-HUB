import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const design = fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_ENDPOINT_RULES_INTEGRATION_DESIGN.md', import.meta.url), 'utf8');
test('Package 8 design enumerates current and future endpoints and dedicated codebase', () => {
  for (const name of ['getMyEmployeeCenter','submitEmployeeFieldForm','getMyLinkedEmployeeCenterV2',
    'submitLinkedEmployeeFieldFormV2','createEmployeeLinkPendingV1','approveEmployeeLinkV1',
    'revokeEmployeeLinkV1','relinkEmployeeIdentityV1','resumeMyEmployeeLinkOperationV1',
    'functions-employee-link/','employee-link-v1']) assert.ok(design.includes(name), name);
});
test('Package 8 design pins rules, cutover, rollback, dependencies, and material decisions', () => {
  for (const marker of ['employeeIdentityLinks','employeeIdentityClaims','employeeIdentityOperations','employeeIdentityAudit',
    'Two-person approval','Role matrix','Package 9 MFA','Legacy unlinked users','Package 6','Package 7','Package 10',
    'memberEmails','foremanEmails','example.invalid','aggregate-only','V1 endpoints']) assert.ok(design.includes(marker), marker);
  assert.match(design,/John confirmed all four recommended choices on 2026-08-31/);
  assert.match(design,/link identity alone never authorizes the project/i);
});
test('Package 8 design grants no deployment, migration, Production, or real-profile authority', () => {
  for (const denial of ['no Production authorization','No automatic migration','no real email','no endpoint, rules, UI, configuration, deployment']) {
    assert.ok(design.toLowerCase().includes(denial.toLowerCase()), denial);
  }
});
