import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,statSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const read=name=>readFileSync(path.join(repo,name));
const text=name=>read(name).toString('utf8');
const sha=name=>createHash('sha256').update(read(name)).digest('hex');
const orchestrator=text('tools/package8-v3-cloudshell-orchestrator.sh');

test('v3 archives and orchestrator have exact independent provenance',()=>{
  const expected={
    '.codex-package8-v3-diagnostic-readback-candidate.tgz':['785de9825d82c40f1f297307afb03471da3d5bfb6df4e2ba06bccfcb53087f43',1603],
    '.codex-package8-v3-inventory-execution-candidate.tgz':['865310aa34bed0fbd71ba1941b30f26fc29592bfaa281d2bd7aff8916b9add61',12564],
    '.codex-package8-v3-orchestrator-candidate.tgz':['1098d7fdcc3294f5964e1d1a45b6f919f3b5a4e1741efa98e92ac33a20181296',3106],
  };
  for(const [name,[digest,size]] of Object.entries(expected)){assert.equal(statSync(path.join(repo,name)).size,size,name);assert.equal(sha(name),digest,name);assert.ok(text('PAL_CONTROL/PACKAGE_8_V3_INVENTORY_TRANSFER_RUNBOOK.md').includes(digest));}
});

test('one-shot orchestration uses only fresh v3 paths and fixed bounded results',()=>{
  for(const value of ['jvpanettiere@gmail.com','pal-safety-hub-staging','.pal-p8-inventory-evidence-v3-2eed846','.pal-p8-v3-orchestration-evidence-97767ed','EVIDENCE_EXISTS','CONTROL_EXISTS','DIAGNOSTIC_V3_COMPLETE_FAIL_P8_COUNTS','DIAGNOSTIC_V3_COMPLETE_FAIL_MANIFEST','P8_V3_ORCHESTRATION_PRESERVED']) assert.ok(orchestrator.includes(value),value);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$WRAPPER"/g)||[]).length,1);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$FULL"/g)||[]).length,1);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$DIAG"/g)||[]).length,1);
  assert.match(orchestrator,/wrapper\.invoked/);assert.match(orchestrator,/full\.invoked/);assert.match(orchestrator,/diagnostic\.invoked/);
  assert.doesNotMatch(orchestrator,/add-iam-policy-binding|remove-iam-policy-binding|auth print-access-token|\bdeploy\b|firebase|rm -rf|unlink/i);
  assert.doesNotMatch(orchestrator,/evidence-v2|v2-orchestration|v2-inventory/);
});

test('archives contain only exact safe regular members and extract byte-identically',()=>{
  if(process.platform!=='win32') return;
  const bash='C:/Program Files/Git/bin/bash.exe';
  const script=`set -Eeuo pipefail
root=$(mktemp -d); trap 'chmod -R u+w "$root" 2>/dev/null || true; rm -rf -- "$root"' EXIT
mkdir "$root/d" "$root/e" "$root/o"
tar -xzf .codex-package8-v3-diagnostic-readback-candidate.tgz -C "$root/d" --no-same-owner --no-same-permissions
tar -xzf .codex-package8-v3-inventory-execution-candidate.tgz -C "$root/e" --no-same-owner --no-same-permissions
tar -xzf .codex-package8-v3-orchestrator-candidate.tgz -C "$root/o" --no-same-owner --no-same-permissions
[[ $(find "$root" -type f | wc -l) == 8 && $(find "$root" -type l | wc -l) == 0 ]]
cmp -s "$root/d/tools/package8-inventory-diagnostic-protocol-v3.sh" "$root/e/tools/package8-inventory-diagnostic-protocol-v3.sh"
for f in $(find "$root" -type f); do [[ "$f" == "$root"/*/tools/* ]]; done
printf V3_ARCHIVE_FIXTURE_PASS`;
  assert.equal(execFileSync(bash,['-lc',script],{cwd:repo,encoding:'utf8'}),'V3_ARCHIVE_FIXTURE_PASS');
});

test('every v1 and v2 artifact remains byte exact',()=>{
  const expected={
    'tools/package8-staging-readonly-inventory-v2.sh':'b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47',
    'tools/package8-inventory-durable-v2-wrapper.sh':'e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d',
    '.codex-package8-v2-diagnostic-readback-candidate.tgz':'cd23f3141e2e8d662b3417b4c760267271de1c3c91e393dc13470dae82cd342e',
    '.codex-package8-v2-inventory-execution-candidate.tgz':'42938fb9eae930395b353dc8ed6ec95bccd73b9e808dd8b5b9e2ca4d1abeebf8',
    '.codex-package8-v2-orchestrator-candidate.tgz':'e7fcc48519b66201ef298c7aa5e7a7aab2072dede3ce654ca7d2045a48296343',
  };
  for(const [name,digest] of Object.entries(expected)) assert.equal(sha(name),digest,name);
});
