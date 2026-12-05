import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const source=readFileSync(path.join(repo,'tools/package8-v4-cloudshell-transfer-launcher.sh'),'utf8');

test('v4 transfer launcher is exact, fail closed, and invokes the orchestrator once',()=>{
  for(const value of [
    '/home/jvpanettiere/.codex-package8-v4-diagnostic-readback-candidate.tgz',
    '/home/jvpanettiere/.codex-package8-v4-inventory-execution-candidate.tgz',
    '/home/jvpanettiere/.codex-package8-v4-orchestrator-candidate.tgz',
    '/tmp/pal-p8-v4-diagnostic-readback-db63225.tgz',
    '/tmp/pal-p8-v4-inventory-execution-db63225.tgz',
    '/tmp/pal-p8-v4-orchestrator-db63225.tgz',
    '28c9cf5040ac322d698959af7118b021551a402d40b47d488113c7c640528577',
    'a9f2c87b76eb646c48a002aba0c5598034447f9314fca6c53fdb8c25e859dbbc',
    'e9e3914c79e15661a9549345b73c87a52114e6f390a15de2f3cdf389647c6fc1',
    'b4b66e3ef2b756e8e52b16b68a6f3b3c0082cd9f04a52e62e78c77cc8d92410e',
  ]) assert.ok(source.includes(value),value);
  assert.equal((source.match(/\/usr\/bin\/bash "\$ORCH_SCRIPT"/g)||[]).length,1);
  assert.match(source,/realpath -e/);
  assert.match(source,/stat -c %u:%a/);
  assert.match(source,/ORCH_SCRIPT_CR/);
  assert.doesNotMatch(source,/rm\b|unlink|firebase|gcloud|curl|wget|add-iam-policy-binding|deploy/i);
});

test('v4 transfer launcher parses as Bash',()=>{
  const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
  execFileSync(bash,['-n','tools/package8-v4-cloudshell-transfer-launcher.sh'],{cwd:repo,stdio:'pipe'});
});
