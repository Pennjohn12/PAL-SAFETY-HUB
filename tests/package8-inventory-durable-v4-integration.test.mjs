import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const read=name=>readFileSync(path.join(repo,name),'utf8');
const sha=name=>createHash('sha256').update(readFileSync(path.join(repo,name))).digest('hex');

test('v4 wrapper binds fresh source protocol mode and evidence root',()=>{
  const wrapper=read('tools/package8-inventory-durable-v4-wrapper.sh');
  assert.match(wrapper,/pal-p8-staging-readonly-inventory-v4\.sh/);
  assert.match(wrapper,/pal-p8-inventory-diagnostic-protocol-v4\.sh/);
  assert.match(wrapper,/\.pal-p8-inventory-evidence-v4-96356ac/);
  assert.match(wrapper,/PAL_P8_DIAGNOSTIC_MODE=fixed-fd3-v4/);
  assert.match(wrapper,/5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc/);
  assert.match(wrapper,/15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648/);
  for(const stage of ['P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC']) assert.match(wrapper,new RegExp(`DIAGNOSTIC_V4_COMPLETE_FAIL_${stage}`));
});

test('v4 readbacks are isolated and success remains conjunctive',()=>{
  const full=read('tools/package8-inventory-durable-v4-readback.sh');
  const diagnostic=read('tools/package8-inventory-durable-v4-diagnostic-readback.sh');
  for(const value of [full,diagnostic]) assert.match(value,/\.pal-p8-inventory-evidence-v4-96356ac/);
  assert.match(full,/P8_INVENTORY_V4_PASS/);
  assert.match(full,/DIAGNOSTIC_V4_COMPLETE_SUCCESS/);
  assert.match(full,/P8_INVENTORY_PARSE_PASS/);
  assert.match(diagnostic,/15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648/);
});

test('v1 through v3 integration bytes remain exact',()=>{
  assert.equal(sha('tools/package8-inventory-durable-v3-wrapper.sh'),'1df622347e1a0ebc3979a2ca7e00cac6fb503c2b7c145e9688435c0ff403b848');
  assert.equal(sha('tools/package8-inventory-durable-v3-readback.sh'),'c7fa150af5f9bc21212f4ff3e8ab2a0ed687e2424fdea737e6842e7b7f0fef21');
  assert.equal(sha('tools/package8-inventory-durable-v3-diagnostic-readback.sh'),'1badfca40c92364689c6065f360f54200bb2106a2ebe5eb92e7b42f17ccf9f17');
});

test('v4 wrapper and readbacks differ from v3 only by reviewed bindings and vocabulary',()=>{
  const normalize=value=>value
    .replaceAll('v4','v3').replaceAll('V4','V3').replaceAll('96356ac','2eed846')
    .replaceAll('40876','40442')
    .replaceAll('5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc','f391d207ec0fb15e88b908a1c4a5f9de0f46b92cbc4ffdedf2d759f66a0034e9')
    .replaceAll('15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648','7e098d67420343d6b94c6e05214c05d42efcadcfd8f6f448dfb2ab2d323554dc')
    .replace('diagnostic:DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCANNER_REVISION|diagnostic:DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|diagnostic:DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCHEDULER|diagnostic:DIAGNOSTIC_V3_COMPLETE_FAIL_P6_EVENTARC','diagnostic:DIAGNOSTIC_V3_COMPLETE_FAIL_P6_BINDING')
    .replace('DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCANNER_REVISION|DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCANNER_TRAFFIC|DIAGNOSTIC_V3_COMPLETE_FAIL_P6_SCHEDULER|DIAGNOSTIC_V3_COMPLETE_FAIL_P6_EVENTARC','DIAGNOSTIC_V3_COMPLETE_FAIL_P6_BINDING');
  for(const kind of ['wrapper','readback','diagnostic-readback']) assert.equal(normalize(read(`tools/package8-inventory-durable-v4-${kind}.sh`)).trimEnd(),read(`tools/package8-inventory-durable-v3-${kind}.sh`).trimEnd());
});
