import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, statSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const file=name=>path.join(repo,name);
const sha=name=>createHash('sha256').update(readFileSync(file(name))).digest('hex');
const runbook=readFileSync(file('PAL_CONTROL/PACKAGE_8_V2_DIAGNOSTIC_TRANSFER_RUNBOOK.md'),'utf8');

test('diagnostic and execution archives have exact independent provenance',()=>{
  const expected={
    '.codex-package8-v2-diagnostic-readback-candidate.tgz':['cd23f3141e2e8d662b3417b4c760267271de1c3c91e393dc13470dae82cd342e',1724],
    '.codex-package8-v2-inventory-execution-candidate.tgz':['42938fb9eae930395b353dc8ed6ec95bccd73b9e808dd8b5b9e2ca4d1abeebf8',12618],
    '.codex-package8-v2-orchestrator-candidate.tgz':['e7fcc48519b66201ef298c7aa5e7a7aab2072dede3ce654ca7d2045a48296343',3055],
  };
  for(const [name,[digest,size]] of Object.entries(expected)) {
    assert.equal(statSync(file(name)).size,size,name);
    assert.equal(sha(name),digest,name);
    assert.match(runbook,new RegExp(digest));
  }
});

test('readback boundary refuses absent evidence and separates execution authority',()=>{
  for(const value of [
    '/home/jvpanettiere/.pal-p8-inventory-evidence-v2-6893b6a',
    'V2_EVIDENCE_NOT_STARTED','V2_EVIDENCE_PREFLIGHT_FAILED',
    'jvpanettiere@gmail.com','pal-safety-hub-staging',
    'Do not use classifier-only approval for this artifact',
  ]) assert.ok(runbook.includes(value),value);
  assert.match(runbook,/invoke the installed readback exactly once/);
  assert.match(runbook,/no token creation, API call, resource query/);
  assert.match(runbook,/cleanup is separate/i);
});

test('inventory execution is exact one-shot and depends on the separate diagnostic readback',()=>{
  for(const value of [
    '/tmp/pal-p8-v2-inventory-execution-ab9f96f.tgz',
    '/tmp/pal-p8-v2-inventory-execution-verify-ab9f96f',
    '/home/jvpanettiere/pal-p8-inventory-durable-v2-wrapper-ab9f96f.sh',
    '/home/jvpanettiere/pal-p8-inventory-durable-v2-readback-ab9f96f.sh',
    '/home/jvpanettiere/pal-p8-inventory-durable-v2-diagnostic-readback-d9990ab.sh',
    '12,618-byte','2,115-byte','310-second',
    '/tmp/pal-p8-v2-orchestrator-b348e11.tgz','c11be53b00fc7176cbf2fb1af530393fb1d01da54de6bb3861a53b29602c1e60',
  ]) assert.ok(runbook.includes(value),value);
  assert.match(runbook,/invoke .*wrapper-ab9f96f\.sh` exactly once/);
  assert.match(runbook,/invoke .*readback-ab9f96f\.sh` exactly once/);
  assert.match(runbook,/invoke .*diagnostic-readback-d9990ab\.sh` exactly once/);
  assert.match(runbook,/A pre-existing target is accepted only if it already passes every one/);
  assert.match(runbook,/Any existing evidence root stops/);
  assert.match(runbook,/Do not retry any invocation/);
  assert.match(runbook,/prohibits tokens, impersonation, Firebase commands, Auth users/);
});
