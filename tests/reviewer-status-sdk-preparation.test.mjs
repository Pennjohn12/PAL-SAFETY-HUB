// No retained SDK import or approved SDK-check invocation. Metadata/refusal only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyReviewerStatusInputs} from '../tools/package8-reviewer-status-sdk-check.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reviewer-status-sdk-r01';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url));
const hash=p=>createHash('sha256').update(read(p)).digest('hex');
const runner=read('tools/package8-reviewer-status-sdk-run.ps1').toString(),checker=read('tools/package8-reviewer-status-sdk-check.mjs').toString();
test('reviewer SDK preparation pins complete47-file11-route disabled profile and preserves predecessor executables',()=>{
  const m=verifyReviewerStatusInputs();assert.equal(m.files.length,47);assert.equal(m.callableNames.length,11);
  for(const [file,size,sha] of [...runner.matchAll(/Require-OwnedFile (?:\$entry|\$builder|\(Join-Path \$repo '[^']+'\)) ([0-9]+) '([0-9a-f]{64})'/g)].map(match=>{
    const file=match[0].includes('$entry')?'tools/package8-reviewer-status-sdk-check.mjs':match[0].includes('$builder')?'tools/package8-linked-field-candidate-source.py':match[0].match(/Join-Path \$repo '([^']+)'/)[1].replaceAll('\\','/');return [file,Number(match[1]),match[2]];
  })){assert.equal(read(file).length,size,file);assert.equal(hash(file),sha,file);}
  assert.equal(hash('tools/package8-closed-native-sdk-run.ps1'),'d67913760626eebe4e3b95ec4dffa5864590d227bbf79e4a7aed3e10001171fc');
  assert.equal(hash('tools/package8-closed-native-sdk-check.mjs'),'e3c54d51d8296fcdba0397d81295e3c9d66b360d99a8a5cf7ae2764f04f7a848');
  assert.equal(hash('tools/package8-submission-callable-run.ps1'),'f1e6631104614543c60afd7710dc4a4c8df2d57e6543764420d769800042654b');
  assert.ok(checker.indexOf('installNativeSdkNetworkDeny(slots)')<checker.indexOf('external[spec]=loadSdk(spec)'));
  for(const text of ['include_assignment_status=True',"'offline' 10000 1048576","'node' 30000 65536",'Require-ExactWorkspaceAcl $retained;Require-Absent $root',
    '[IO.FileMode]::CreateNew','[IO.FileShare]::None',"'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled'",'demo-pal-reviewer-status-sdk'])assert.ok(runner.includes(text),text);
  assert.doesNotMatch(runner,/Remove-Item|Invoke-WebRequest|pnpm|npm |firebase\.exe|java\.exe|Start-Process/);
  assert.doesNotMatch(checker,/applicationDefault\(|getAccessToken|cert\(|fetch\(/);
});
test('reviewer SDK native parser and approval/environment refusals preserve both consumed evidence roots',()=>{
  const previous='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-closed-native-sdk-r02';
  const snapshot=()=>[previous,root].map(base=>Object.fromEntries(['offline.stdout','offline.stderr','offline.result.json','node.stdout','node.stderr','node.result.json','sdk-check.lock']
    .map(n=>[n,createHash('sha256').update(fs.readFileSync(base+'/'+n)).digest('hex')])));
  const before=snapshot();assert.equal(createHash('sha256').update(fs.readFileSync(pwsh)).digest('hex'),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const parse=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',"$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) 'tools/package8-reviewer-status-sdk-run.ps1'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parse.status,0,parse.stderr);assert.equal(parse.stdout.trim(),'PARSER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File','tools/package8-reviewer-status-sdk-run.ps1'],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_REVIEWER_STATUS_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  for(const args of [[],['--approved-reviewer-status-sdk']]){
    const r=spawnSync(process.execPath,['tools/package8-reviewer-status-sdk-check.mjs',...args],{encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot,GCLOUD_PROJECT:'wrong'}});
    assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'P8_REVIEWER_STATUS_SDK_FAIL|GUARD');
  }
  assert.deepEqual(snapshot(),before);
});
