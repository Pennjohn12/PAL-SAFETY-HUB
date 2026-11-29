import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const source=readFileSync(path.join(repo,'tools/package8-v5-cloudshell-transfer-launcher.sh'),'utf8');

test('v5 transfer launcher is exact, fail closed, and invokes the orchestrator once',()=>{
  for(const value of [
    '/home/jvpanettiere/.codex-package8-v5-diagnostic-readback-candidate.tgz',
    '/home/jvpanettiere/.codex-package8-v5-inventory-execution-candidate.tgz',
    '/home/jvpanettiere/.codex-package8-v5-orchestrator-candidate.tgz',
    '/tmp/pal-p8-v5-diagnostic-readback-c7319af.tgz',
    '/tmp/pal-p8-v5-inventory-execution-c7319af.tgz',
    '/tmp/pal-p8-v5-orchestrator-c7319af.tgz',
    'ce85e3d2efcb3fbeec99c2db56a66f122ab1bdc9b8f5fdd3da99b222e3ca1b56',
    '0d523283a54550043b382d97b855a8d8cc657ac69d8d4e857032da8a159ddb9b',
    'b6862c078599d8008fe948c242341261224546724f218d9149b7138c9139862c',
    'b6990b7de7b281b01f9f8e127518adec51fc043cac2958514b801cfd440a6388',
  ]) assert.ok(source.includes(value),value);
  assert.equal((source.match(/\/usr\/bin\/bash "\$ORCH_SCRIPT"/g)||[]).length,1);
  assert.match(source,/realpath -e/);
  assert.match(source,/stat -c %u:%a/);
  assert.match(source,/ORCH_SCRIPT_CR/);
  assert.doesNotMatch(source,/rm\b|unlink|firebase|gcloud|curl|wget|add-iam-policy-binding|deploy/i);
});

test('v5 transfer launcher parses as Bash',()=>{
  const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
  execFileSync(bash,['-n','tools/package8-v5-cloudshell-transfer-launcher.sh'],{cwd:repo,stdio:'pipe'});
});
