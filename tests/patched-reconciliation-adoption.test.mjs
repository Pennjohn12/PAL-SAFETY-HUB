// Exact local adoption/source checks only. No manager, SDK or external request.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildPatchedReconciliationSource,buildReconciliationSource,PATCHED_DEPENDENCY_PINS} from '../tools/package8-reconciliation-source.mjs';
import {buildSdkAuditPatchCandidate,validateSdkPatchLock,SDK_PATCH_ROOT} from '../tools/package8-sdk-audit-patch-candidate.mjs';
import {historicalSdkRead} from './helpers/historical-sdk-dependency-inputs.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
test('adoption equals the audited exact candidate bytes with no direct SDK or script policy changes',()=>{
  const candidate=buildSdkAuditPatchCandidate(historicalSdkRead);
  for(const [name,pin] of Object.entries(PATCHED_DEPENDENCY_PINS)){
    const bytes=fs.readFileSync(name),saved=fs.readFileSync(SDK_PATCH_ROOT+'/source/'+name.split('/').at(-1));
    assert.equal(sha(bytes),pin);assert.deepEqual(bytes,saved);
  }
  assert.deepEqual(fs.readFileSync('functions-employee-link/pnpm-workspace.yaml'),candidate.workspaceYaml);
  assert.deepEqual(fs.readFileSync('functions-employee-link/package.json'),candidate.packageJson);
  assert.equal(validateSdkPatchLock(fs.readFileSync('functions-employee-link/pnpm-lock.yaml','utf8')),true);
  assert.throws(()=>buildSdkAuditPatchCandidate(),/^Error: SDK_PATCH_CANDIDATE_DENIED$/); // Consumed boundary cannot silently retarget.
});
test('new closed source changes only two dependency files from historical reconciliation and keeps fourteen disabled routes',()=>{
  const old=buildReconciliationSource(historicalSdkRead),current=buildPatchedReconciliationSource();
  assert.deepEqual(Object.keys(current.files).sort(),Object.keys(old.files).sort());
  assert.deepEqual(Object.keys(current.files).filter(k=>current.files[k]!==old.files[k]).sort(),['pnpm-lock.yaml','pnpm-workspace.yaml']);
  assert.deepEqual(current.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json')));
  assert.equal(current.manifest.files.length,51);assert.equal(current.manifest.callableNames.length,14);
  assert.match(current.files['.env.pal-safety-hub-staging'],/ACTIVATION_MODE=disabled/);
  assert.deepEqual(old.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_SOURCE_MANIFEST.json')));
  assert.throws(()=>buildReconciliationSource(),/^Error: RECONCILIATION_SOURCE_DENIED$/);
});
test('patched source denies dependency, unchanged source and historical artifact drift without fallback',()=>{
  for(const name of [...Object.keys(PATCHED_DEPENDENCY_PINS),'functions-employee-link/package.json',
    'functions/ordinary-field-history.js','functions/linked-field-submission-transaction.js',
    'PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json']){
    assert.throws(()=>buildPatchedReconciliationSource(p=>p===name?Buffer.from('PRIVATE altered'):fs.readFileSync(p)),/^Error: RECONCILIATION_SOURCE_DENIED$/);
  }
});
