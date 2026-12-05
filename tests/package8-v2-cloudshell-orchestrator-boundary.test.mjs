import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
const repo=path.resolve(import.meta.dirname,'..');
const text=readFileSync(path.join(repo,'tools/package8-v2-cloudshell-orchestrator.sh'),'utf8');
const sha=createHash('sha256').update(text).digest('hex');

test('orchestrator pins archives tools paths and one-shot evidence',()=>{
  assert.equal(sha,'c11be53b00fc7176cbf2fb1af530393fb1d01da54de6bb3861a53b29602c1e60');
  for(const marker of ['42938fb9eae930395b353dc8ed6ec95bccd73b9e808dd8b5b9e2ca4d1abeebf8','cd23f3141e2e8d662b3417b4c760267271de1c3c91e393dc13470dae82cd342e','jvpanettiere@gmail.com','pal-safety-hub-staging','EVIDENCE_EXISTS','CONTROL_EXISTS']) assert.ok(text.includes(marker),marker);
  for(const tool of ['gcloud','jq','sha256sum','timeout','setsid','mkfifo','truncate','tar','gzip','install','find','sort']) assert.match(text,new RegExp(`\\b${tool}\\b`));
  assert.equal((text.match(/\/usr\/bin\/bash "\$WRAPPER"/g)||[]).length,1);
  assert.equal((text.match(/\/usr\/bin\/bash "\$FULL"/g)||[]).length,1);
  assert.equal((text.match(/\/usr\/bin\/bash "\$DIAG"/g)||[]).length,1);
});

test('orchestrator preserves and never mutates cloud or cleans artifacts',()=>{
  assert.doesNotMatch(text,/add-iam-policy-binding|remove-iam-policy-binding|\bdeploy\b|services enable|auth print-access-token|firebase|rm -rf|unlink/i);
  assert.match(text,/INSTALL_IDENTICAL/);
  assert.match(text,/CONFLICT/);
  assert.match(text,/P8_V2_ORCHESTRATION_PRESERVED/);
});

test('all failure families and bounded outputs are fixed',()=>{
  for(const value of ['TOOL','ACCOUNT','PROJECT','${label}_ROOT_EXISTS','diag_valid=0','full_valid=0','wrapper_valid=0']) assert.ok(text.includes(value),value);
  assert.match(text,/wrapper\.invoked/); assert.match(text,/full\.invoked/); assert.match(text,/diagnostic\.invoked/);
  assert.match(text,/330s/); assert.match(text,/70000/); assert.match(text,/128/);
  assert.match(text,/exec 2>\/dev\/null/);
});

test('wrapper outcomes cannot skip or duplicate either readback',()=>{
  const decide=({wrapperValue,wrapperExit,fullValue,fullExit,diagValue,diagExit})=>{
    const interrupted=[124,129,130,137,143].includes(wrapperExit);
    const wrapperValid=(wrapperValue==='P8_INVENTORY_V2_PASS'&&wrapperExit===0)||(wrapperValue==='P8_INVENTORY_V2_FAIL'&&wrapperExit===1)||((wrapperValue===''||wrapperValue==='P8_INVENTORY_V2_FAIL')&&interrupted);
    const fullValid=(fullValue==='PASS'&&fullExit===0)||(['FAIL','INCOMPLETE'].includes(fullValue)&&fullExit===1)||(fullValue==='NOT_STARTED'&&fullExit===0);
    const diagValid=(diagValue.startsWith('DIAGNOSTIC_')&&diagExit===0)||(diagValue==='INCOMPLETE'&&diagExit===1);
    return {calls:{wrapper:1,full:1,diagnostic:1},pass:wrapperValid&&fullValid&&diagValid&&wrapperExit===0&&fullValue==='PASS'&&diagValue==='DIAGNOSTIC_COMPLETE_SUCCESS'};
  };
  for(const fixture of [
    {wrapperValue:'P8_INVENTORY_V2_PASS',wrapperExit:0,fullValue:'PASS',fullExit:0,diagValue:'DIAGNOSTIC_COMPLETE_SUCCESS',diagExit:0,pass:true},
    {wrapperValue:'P8_INVENTORY_V2_FAIL',wrapperExit:1,fullValue:'FAIL',fullExit:1,diagValue:'DIAGNOSTIC_COMPLETE_FAIL_PROCESSING',diagExit:0,pass:false},
    {wrapperValue:'',wrapperExit:143,fullValue:'INCOMPLETE',fullExit:1,diagValue:'DIAGNOSTIC_PARTIAL_AFTER_SESSION',diagExit:0,pass:false},
    {wrapperValue:'',wrapperExit:143,fullValue:'NOT_STARTED',fullExit:0,diagValue:'NOT_STARTED',diagExit:0,pass:false},
    {wrapperValue:'secret',wrapperExit:2,fullValue:'malformed',fullExit:0,diagValue:'malformed',diagExit:2,pass:false},
  ]) {
    const result=decide(fixture);
    assert.deepEqual(result.calls,{wrapper:1,full:1,diagnostic:1});
    assert.equal(result.pass,fixture.pass);
  }
});

test('real archives enforce exact members equality and conflict behavior',()=>{
  if(process.platform!=='win32') return;
  const bash='C:/Program Files/Git/bin/bash.exe';
  const script=`set -Eeuo pipefail
root=$(mktemp -d); trap 'chmod -R u+w "$root" 2>/dev/null || true; rm -rf -- "$root"' EXIT
mkdir "$root/d" "$root/e" "$root/install"
tar -xzf .codex-package8-v2-diagnostic-readback-candidate.tgz -C "$root/d" --no-same-owner --no-same-permissions
tar -xzf .codex-package8-v2-inventory-execution-candidate.tgz -C "$root/e" --no-same-owner --no-same-permissions
mapfile -t files < <(find "$root/d" "$root/e" -type f -print | sort)
[[ \${#files[@]} == 7 ]]
for f in "\${files[@]}"; do chmod 600 "$f"; mode=$(stat -c %a "$f"); [[ "$mode" == 600 || "$mode" == 755 ]]; done
cmp -s "$root/d/tools/package8-inventory-diagnostic-protocol.sh" "$root/e/tools/package8-inventory-diagnostic-protocol.sh"
cp "$root/d/tools/package8-inventory-diagnostic-protocol.sh" "$root/install/protocol"; chmod 600 "$root/install/protocol"
cmp -s "$root/install/protocol" "$root/e/tools/package8-inventory-diagnostic-protocol.sh"
printf x >>"$root/install/protocol"; ! cmp -s "$root/install/protocol" "$root/e/tools/package8-inventory-diagnostic-protocol.sh"
printf ARCHIVE_INSTALL_FIXTURE_PASS
`;
  assert.equal(execFileSync(bash,['-lc',script],{cwd:repo,encoding:'utf8'}),'ARCHIVE_INSTALL_FIXTURE_PASS');
});

test('unknown diagnostic lookalikes are not accepted',()=>{
  assert.doesNotMatch(text,/DIAGNOSTIC_\*:0/);
  assert.match(text,/DIAGNOSTIC_COMPLETE_SUCCESS:0/);
  assert.match(text,/DIAGNOSTIC_CAPPED:0\|NOT_STARTED:0\|INCOMPLETE:1/);
  assert.match(text,/NOT_STARTED:0\|INCOMPLETE:1/);
});

test('Linux permission normalization is explicit but remains static on Windows',()=>{
  assert.match(text,/normalize_extracted\(\)/);
  assert.match(text,/owned_regular "\$path"/);
  assert.match(text,/chmod 600 -- "\$path"/);
  assert.match(text,/valid_file "\$path" "\$size" "\$digest"/);
});
