import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
const protocol=path.join(repo,'tools/package8-inventory-diagnostic-protocol-v3.sh');
const text=name=>readFileSync(path.join(repo,name),'utf8');
const sha=name=>createHash('sha256').update(readFileSync(path.join(repo,name))).digest('hex');
const classify=lines=>{
  const root=mkdtempSync(path.join(os.tmpdir(),'p8-v3-'));
  try { const input=path.join(root,'events'); writeFileSync(input,`${lines.join('\n')}\n`); return execFileSync(bash,[protocol,input],{encoding:'utf8'}).trim(); }
  finally { rmSync(root,{recursive:true,force:true}); }
};
const prefix=['P8_DIAG_V3 P7_SELF_TEST_PASS','P8_DIAG_V3 SESSION_PASS','P8_DIAG_V3 PROPOSED_SA_ABSENT'];
const stages=['P8_COUNTS','P7_BINDING','P6_BINDING','API_CHECKS','IAM_COUNTS','MANIFEST'];

test('v3 protocol identifies each exact processing failure and nothing dynamic',()=>{
  const seen=[];
  for(const stage of stages){
    seen.push(`P8_DIAG_V3 STAGE_${stage}`);
    assert.equal(classify([...prefix,...seen,'P8_DIAG_V3 FAIL_PROCESSING','P8_DIAG_V3 CLEANUP_PASS']),`DIAGNOSTIC_V3_COMPLETE_FAIL_${stage}`);
  }
  assert.equal(classify([...prefix,'P8_DIAG_V3 STAGE_P8_COUNTS','P8_DIAG_V3 STAGE_P7_BINDING','P8_DIAG_V3 FAIL_PROCESSING secret']), 'DIAGNOSTIC_V3_INVALID');
  assert.equal(classify([...prefix,'P8_DIAG_V3 STAGE_P7_BINDING','P8_DIAG_V3 FAIL_PROCESSING','P8_DIAG_V3 CLEANUP_PASS']), 'DIAGNOSTIC_V3_INVALID');
});

test('v3 protocol covers success cleanup and early failures',()=>{
  const all=stages.map(stage=>`P8_DIAG_V3 STAGE_${stage}`);
  assert.equal(classify([...prefix,...all,'P8_DIAG_V3 SOURCE_SUCCESS','P8_DIAG_V3 CLEANUP_PASS']),'DIAGNOSTIC_V3_COMPLETE_SUCCESS');
  assert.equal(classify(['P8_DIAG_V3 FAIL_STARTUP','P8_DIAG_V3 CLEANUP_PASS']),'DIAGNOSTIC_V3_COMPLETE_FAIL_STARTUP');
  assert.equal(classify([...prefix,'P8_DIAG_V3 FAIL_INFRASTRUCTURE','P8_DIAG_V3 CLEANUP_PASS']),'DIAGNOSTIC_V3_COMPLETE_FAIL_INFRASTRUCTURE');
  assert.equal(classify([...prefix,...all,'P8_DIAG_V3 FAIL_FINAL_OUTPUT','P8_DIAG_V3 CLEANUP_FAIL']),'DIAGNOSTIC_V3_CLEANUP_FAILED');
});

test('v3 source and wrapper are isolated while every v2 byte remains exact',()=>{
  assert.equal(sha('tools/package8-staging-readonly-inventory-v2.sh'),'b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47');
  assert.equal(sha('tools/package8-inventory-durable-v2-wrapper.sh'),'e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d');
  assert.equal(sha('tools/package8-inventory-durable-v2-readback.sh'),'3db93bd6f7cdd826fdd0ebea890f5f55db983064d25411809cb6731be1403bb0');
  assert.equal(sha('tools/package8-inventory-durable-v2-diagnostic-readback.sh'),'a58d035c40b683560cd3007f74f2f41ff78da7d6c0aef4722990eef62a0465c7');
  const source=text('tools/package8-staging-readonly-inventory-v3.sh');
  for(const stage of stages) assert.match(source,new RegExp(`processing_stage=${stage}\\ndiagnostic_event STAGE_${stage}`));
  assert.doesNotMatch(source,/P8_DIAG %s/);
  const wrapper=text('tools/package8-inventory-durable-v3-wrapper.sh');
  assert.match(wrapper,/\.pal-p8-inventory-evidence-v3-2eed846/);
  assert.match(wrapper,/PAL_P8_DIAGNOSTIC_MODE=fixed-fd3-v3/);
  assert.match(wrapper,/f391d207ec0fb15e88b908a1c4a5f9de0f46b92cbc4ffdedf2d759f66a0034e9/);
  assert.match(wrapper,/7e098d67420343d6b94c6e05214c05d42efcadcfd8f6f448dfb2ab2d323554dc/);
});
