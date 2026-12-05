import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
const protocol=path.join(repo,'tools/package8-inventory-diagnostic-protocol-v4.sh');
const text=name=>readFileSync(path.join(repo,name),'utf8');
const sha=name=>createHash('sha256').update(readFileSync(path.join(repo,name))).digest('hex');
const classify=lines=>{const root=mkdtempSync(path.join(os.tmpdir(),'p8-v4-'));try{const input=path.join(root,'events');writeFileSync(input,`${lines.join('\n')}\n`);return execFileSync(bash,[protocol,input],{encoding:'utf8'}).trim();}finally{rmSync(root,{recursive:true,force:true});}};
const prefix=['P8_DIAG_V4 P7_SELF_TEST_PASS','P8_DIAG_V4 SESSION_PASS','P8_DIAG_V4 PROPOSED_SA_ABSENT'];
const stages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'];

test('v4 protocol classifies every exact P6 substage',()=>{
  const seen=[];
  for(const stage of stages){seen.push(`P8_DIAG_V4 STAGE_${stage}`);assert.equal(classify([...prefix,...seen,'P8_DIAG_V4 FAIL_PROCESSING','P8_DIAG_V4 CLEANUP_PASS']),`DIAGNOSTIC_V4_COMPLETE_FAIL_${stage}`);}
});

test('v4 protocol rejects missing reordered duplicate suffixed and over-cap evidence',()=>{
  const start=[...prefix,'P8_DIAG_V4 STAGE_P8_COUNTS','P8_DIAG_V4 STAGE_P7_BINDING'];
  assert.equal(classify([...prefix,'P8_DIAG_V4 STAGE_P6_SCANNER_REVISION','P8_DIAG_V4 FAIL_PROCESSING','P8_DIAG_V4 CLEANUP_PASS']),'DIAGNOSTIC_V4_INVALID');
  assert.equal(classify([...start,'P8_DIAG_V4 STAGE_P6_SCANNER_REVISION','P8_DIAG_V4 STAGE_P6_SCANNER_REVISION']),'DIAGNOSTIC_V4_INVALID');
  assert.equal(classify([...start,'P8_DIAG_V4 STAGE_P6_SCANNER_REVISION secret']),'DIAGNOSTIC_V4_INVALID');
  assert.equal(classify([`P8_DIAG_V4 ${'X'.repeat(8200)}`]),'DIAGNOSTIC_V4_INVALID');
});

test('v4 protocol covers success cleanup and early failures',()=>{
  const all=stages.map(stage=>`P8_DIAG_V4 STAGE_${stage}`);
  assert.equal(classify([...prefix,...all,'P8_DIAG_V4 SOURCE_SUCCESS','P8_DIAG_V4 CLEANUP_PASS']),'DIAGNOSTIC_V4_COMPLETE_SUCCESS');
  assert.equal(classify(['P8_DIAG_V4 FAIL_STARTUP','P8_DIAG_V4 CLEANUP_PASS']),'DIAGNOSTIC_V4_COMPLETE_FAIL_STARTUP');
  assert.equal(classify([...prefix,...all,'P8_DIAG_V4 FAIL_FINAL_OUTPUT','P8_DIAG_V4 CLEANUP_FAIL']),'DIAGNOSTIC_V4_CLEANUP_FAILED');
});

test('v4 source emits fixed ordered P6 substages and preserves v1-v3 bytes',()=>{
  const source=text('tools/package8-staging-readonly-inventory-v4.sh');
  for(const stage of stages) assert.match(source,new RegExp(`processing_stage=${stage}\\ndiagnostic_event STAGE_${stage}`));
  assert.match(source,/fixed-fd3-v4/);
  assert.doesNotMatch(source,/P8_DIAG_V3/);
  assert.equal(sha('tools/package8-staging-readonly-inventory-v3.sh'),'f391d207ec0fb15e88b908a1c4a5f9de0f46b92cbc4ffdedf2d759f66a0034e9');
  assert.equal(sha('tools/package8-inventory-diagnostic-protocol-v3.sh'),'7e098d67420343d6b94c6e05214c05d42efcadcfd8f6f448dfb2ab2d323554dc');
  assert.equal(sha('tools/package8-inventory-durable-v3-wrapper.sh'),'1df622347e1a0ebc3979a2ca7e00cac6fb503c2b7c145e9688435c0ff403b848');
  assert.equal(sha('tools/package8-inventory-durable-v3-readback.sh'),'c7fa150af5f9bc21212f4ff3e8ab2a0ed687e2424fdea737e6842e7b7f0fef21');
  assert.equal(sha('tools/package8-inventory-durable-v3-diagnostic-readback.sh'),'1badfca40c92364689c6065f360f54200bb2106a2ebe5eb92e7b42f17ccf9f17');
});
