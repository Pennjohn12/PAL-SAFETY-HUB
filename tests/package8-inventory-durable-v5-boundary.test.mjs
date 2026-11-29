import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
const read=name=>readFileSync(path.join(repo,name),'utf8');
const sha=name=>createHash('sha256').update(readFileSync(path.join(repo,name))).digest('hex');

test('v5 durable chain binds only fresh source protocol and evidence',()=>{
  const wrapper=read('tools/package8-inventory-durable-v5-wrapper.sh');
  const full=read('tools/package8-inventory-durable-v5-readback.sh');
  const diagnostic=read('tools/package8-inventory-durable-v5-diagnostic-readback.sh');
  assert.match(wrapper,/pal-p8-staging-readonly-inventory-v5\.sh/);
  assert.match(wrapper,/SOURCE_SIZE='44069'/);
  assert.match(wrapper,/SOURCE_SHA='9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd'/);
  assert.match(wrapper,/DIAGNOSTIC_V5_SHA='d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6'/);
  assert.match(wrapper,/PAL_P8_DIAGNOSTIC_MODE=fixed-fd3-v5/);
  for(const value of [wrapper,full,diagnostic]){
    assert.match(value,/\.pal-p8-inventory-evidence-v5-a5187de/);
    assert.doesNotMatch(value,/evidence-v4|P8_INVENTORY_V4|DIAGNOSTIC_V4|fixed-fd3-v4/);
  }
});

test('v5 protocol accepts complete ordered success and exact scanner failure',()=>{
  const root=mkdtempSync(path.join(os.tmpdir(),'p8-v5-protocol-'));
  try{
    const file=path.join(root,'events');
    const prefix=['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT','P8_DIAG_V5 STAGE_P8_COUNTS','P8_DIAG_V5 STAGE_P7_BINDING'];
    writeFileSync(file,[...prefix,'P8_DIAG_V5 STAGE_P6_SCANNER_REVISION','P8_DIAG_V5 FAIL_PROCESSING','P8_DIAG_V5 CLEANUP_PASS'].join('\n')+'\n');
    assert.equal(execFileSync(bash,['tools/package8-inventory-diagnostic-protocol-v5.sh',file],{cwd:repo,encoding:'utf8'}).trim(),'DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION');
    const stages=['P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'];
    writeFileSync(file,[...prefix,...stages.map(x=>`P8_DIAG_V5 STAGE_${x}`),'P8_DIAG_V5 SOURCE_SUCCESS','P8_DIAG_V5 CLEANUP_PASS'].join('\n')+'\n');
    assert.equal(execFileSync(bash,['tools/package8-inventory-diagnostic-protocol-v5.sh',file],{cwd:repo,encoding:'utf8'}).trim(),'DIAGNOSTIC_V5_COMPLETE_SUCCESS');
  } finally { rmSync(root,{recursive:true,force:true}); }
});

test('v5 scripts parse and all prior v4 chain bytes remain exact',()=>{
  for(const file of ['package8-inventory-diagnostic-protocol-v5.sh','package8-inventory-durable-v5-wrapper.sh','package8-inventory-durable-v5-readback.sh','package8-inventory-durable-v5-diagnostic-readback.sh']) execFileSync(bash,['-n',`tools/${file}`],{cwd:repo});
  assert.equal(sha('tools/package8-inventory-diagnostic-protocol-v4.sh'),'15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648');
  assert.equal(sha('tools/package8-inventory-durable-v4-wrapper.sh'),'b4801334eb66786193cf3119624fc5eff4997989cb2a0297132e06f7ac690b05');
  assert.equal(sha('tools/package8-inventory-durable-v4-readback.sh'),'7bc1bce089c5b5b2cb4abc2b367ac60964092b8af32435dee0384dcbedcdffa5');
  assert.equal(sha('tools/package8-inventory-durable-v4-diagnostic-readback.sh'),'8167bd218a8c6d9d7067ccdcadedff9ea2085a88a3a47a1cb323fda90bacbc7f');
});
