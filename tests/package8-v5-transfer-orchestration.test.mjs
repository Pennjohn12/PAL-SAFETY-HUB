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
const orchestrator=text('tools/package8-v5-cloudshell-orchestrator.sh');

test('v5 archives and orchestrator have exact independent provenance',()=>{
  const expected={
    '.codex-package8-v5-diagnostic-readback-candidate.tgz':['ce85e3d2efcb3fbeec99c2db56a66f122ab1bdc9b8f5fdd3da99b222e3ca1b56',1670],
    '.codex-package8-v5-inventory-execution-candidate.tgz':['0d523283a54550043b382d97b855a8d8cc657ac69d8d4e857032da8a159ddb9b',12953],
    '.codex-package8-v5-orchestrator-candidate.tgz':['b6862c078599d8008fe948c242341261224546724f218d9149b7138c9139862c',3143],
  };
  for(const [name,[digest,size]] of Object.entries(expected)){assert.equal(statSync(path.join(repo,name)).size,size,name);assert.equal(sha(name),digest,name);assert.ok(text('PAL_CONTROL/PACKAGE_8_V5_INVENTORY_TRANSFER_RUNBOOK.md').includes(digest));}
});

test('one-shot orchestration uses only fresh v5 paths and fixed bounded results',()=>{
  for(const value of ['jvpanettiere@gmail.com','pal-safety-hub-staging','.pal-p8-inventory-evidence-v5-a5187de','.pal-p8-v5-orchestration-evidence-c7319af','EVIDENCE_EXISTS','CONTROL_EXISTS','DIAGNOSTIC_V5_COMPLETE_FAIL_P6_SCANNER_REVISION','DIAGNOSTIC_V5_COMPLETE_FAIL_P6_EVENTARC','P8_V5_ORCHESTRATION_PRESERVED']) assert.ok(orchestrator.includes(value),value);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$WRAPPER"/g)||[]).length,1);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$FULL"/g)||[]).length,1);
  assert.equal((orchestrator.match(/\/usr\/bin\/bash "\$DIAG"/g)||[]).length,1);
  assert.match(orchestrator,/wrapper\.invoked/);assert.match(orchestrator,/full\.invoked/);assert.match(orchestrator,/diagnostic\.invoked/);
  assert.doesNotMatch(orchestrator,/add-iam-policy-binding|remove-iam-policy-binding|auth print-access-token|\bdeploy\b|firebase|rm -rf|unlink/i);
  assert.doesNotMatch(orchestrator,/evidence-v2|v2-orchestration|v2-inventory/);
});

test('every exact v5 P6 diagnostic is valid but cannot produce orchestration PASS',()=>{
  const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
  const values=['SCANNER_REVISION','SCANNER_TRAFFIC','SCHEDULER','EVENTARC'].map(value=>`DIAGNOSTIC_V5_COMPLETE_FAIL_P6_${value}`);
  const alternatives=values.map(value=>`${value}:0`).join('|');
  assert.ok(orchestrator.includes(alternatives));
  for(const value of values){
    const result=execFileSync(bash,['-lc',`case "$1:$2" in ${alternatives}) printf VALID_NONPASS;; *) printf REJECT;; esac`,'p8-case',value,'0'],{encoding:'utf8'});
    assert.equal(result,'VALID_NONPASS',value);
    const nonzero=execFileSync(bash,['-lc',`case "$1:$2" in ${alternatives}) printf VALID_NONPASS;; *) printf REJECT;; esac`,'p8-case',value,'1'],{encoding:'utf8'});
    assert.equal(nonzero,'REJECT',`${value}:1`);
  }
  const wrong=execFileSync(bash,['-lc',`case "$1:$2" in ${alternatives}) printf VALID_NONPASS;; *) printf REJECT;; esac`,'p8-case','DIAGNOSTIC_V5_COMPLETE_FAIL_P6_UNKNOWN','0'],{encoding:'utf8'});
  assert.equal(wrong,'REJECT');
});

test('archives contain only exact safe regular members and extract byte-identically',()=>{
  if(process.platform!=='win32') return;
  const bash='C:/Program Files/Git/bin/bash.exe';
  const script=`set -Eeuo pipefail
root=$(mktemp -d); trap 'chmod -R u+w "$root" 2>/dev/null || true; rm -rf -- "$root"' EXIT
mkdir "$root/d" "$root/e" "$root/o"
tar -xzf .codex-package8-v5-diagnostic-readback-candidate.tgz -C "$root/d" --no-same-owner --no-same-permissions
tar -xzf .codex-package8-v5-inventory-execution-candidate.tgz -C "$root/e" --no-same-owner --no-same-permissions
tar -xzf .codex-package8-v5-orchestrator-candidate.tgz -C "$root/o" --no-same-owner --no-same-permissions
[[ $(find "$root" -type f | wc -l) == 8 && $(find "$root" -type l | wc -l) == 0 ]]
cmp -s "$root/d/tools/package8-inventory-diagnostic-protocol-v5.sh" "$root/e/tools/package8-inventory-diagnostic-protocol-v5.sh"
for f in $(find "$root" -type f); do [[ "$f" == "$root"/*/tools/* ]]; done
printf V5_ARCHIVE_FIXTURE_PASS`;
  assert.equal(execFileSync(bash,['-lc',script],{cwd:repo,encoding:'utf8'}),'V5_ARCHIVE_FIXTURE_PASS');
});

test('every v1 through v4 artifact remains byte exact',()=>{
  const expected={
    'tools/package8-staging-readonly-inventory-v2.sh':'b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47',
    'tools/package8-inventory-durable-v2-wrapper.sh':'e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d',
    '.codex-package8-v2-diagnostic-readback-candidate.tgz':'cd23f3141e2e8d662b3417b4c760267271de1c3c91e393dc13470dae82cd342e',
    '.codex-package8-v2-inventory-execution-candidate.tgz':'42938fb9eae930395b353dc8ed6ec95bccd73b9e808dd8b5b9e2ca4d1abeebf8',
    '.codex-package8-v2-orchestrator-candidate.tgz':'e7fcc48519b66201ef298c7aa5e7a7aab2072dede3ce654ca7d2045a48296343',
    'tools/package8-staging-readonly-inventory-v3.sh':'f391d207ec0fb15e88b908a1c4a5f9de0f46b92cbc4ffdedf2d759f66a0034e9',
    'tools/package8-inventory-diagnostic-protocol-v3.sh':'7e098d67420343d6b94c6e05214c05d42efcadcfd8f6f448dfb2ab2d323554dc',
    'tools/package8-inventory-durable-v3-wrapper.sh':'1df622347e1a0ebc3979a2ca7e00cac6fb503c2b7c145e9688435c0ff403b848',
    'tools/package8-inventory-durable-v3-readback.sh':'c7fa150af5f9bc21212f4ff3e8ab2a0ed687e2424fdea737e6842e7b7f0fef21',
    'tools/package8-inventory-durable-v3-diagnostic-readback.sh':'1badfca40c92364689c6065f360f54200bb2106a2ebe5eb92e7b42f17ccf9f17',
    'tools/package8-v3-cloudshell-orchestrator.sh':'71cd386195a2bdafda2fcdd460254c1fe55414f1c371a5693183427e16978ef6',
    '.codex-package8-v3-diagnostic-readback-candidate.tgz':'785de9825d82c40f1f297307afb03471da3d5bfb6df4e2ba06bccfcb53087f43',
    '.codex-package8-v3-inventory-execution-candidate.tgz':'865310aa34bed0fbd71ba1941b30f26fc29592bfaa281d2bd7aff8916b9add61',
    '.codex-package8-v3-orchestrator-candidate.tgz':'1098d7fdcc3294f5964e1d1a45b6f919f3b5a4e1741efa98e92ac33a20181296',
    'tools/package8-staging-readonly-inventory-v4.sh':'5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc',
    'tools/package8-inventory-diagnostic-protocol-v4.sh':'15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648',
    'tools/package8-inventory-durable-v4-wrapper.sh':'b4801334eb66786193cf3119624fc5eff4997989cb2a0297132e06f7ac690b05',
    'tools/package8-inventory-durable-v4-readback.sh':'7bc1bce089c5b5b2cb4abc2b367ac60964092b8af32435dee0384dcbedcdffa5',
    'tools/package8-inventory-durable-v4-diagnostic-readback.sh':'8167bd218a8c6d9d7067ccdcadedff9ea2085a88a3a47a1cb323fda90bacbc7f',
    '.codex-package8-v4-diagnostic-readback-candidate.tgz':'28c9cf5040ac322d698959af7118b021551a402d40b47d488113c7c640528577',
    '.codex-package8-v4-inventory-execution-candidate.tgz':'a9f2c87b76eb646c48a002aba0c5598034447f9314fca6c53fdb8c25e859dbbc',
    '.codex-package8-v4-orchestrator-candidate.tgz':'e9e3914c79e15661a9549345b73c87a52114e6f390a15de2f3cdf389647c6fc1',
  };
  for(const [name,digest] of Object.entries(expected)) assert.equal(sha(name),digest,name);
});
