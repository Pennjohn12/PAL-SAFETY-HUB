// Metadata, source-model and refusal ONLY. Actual SDK approval remains separate.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyPatchedReconciliationInputs,PATCHED_SDK_ROOT,PATCHED_SDK_PINS} from '../tools/package8-patched-reconciliation-sdk-check.mjs';
const node='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-r02';
const hash=p=>createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const evidence=()=>!fs.existsSync(root)?null:Object.fromEntries(['offline.stdout','offline.result.json','node.stdout','node.result.json']
  .map(name=>[name,hash(root+'/'+name)]));
test('patched qualification source and retained metadata are exact, current and distinct from consumed roots without importing SDK',()=>{
  const result=verifyPatchedReconciliationInputs();assert.equal(result.manifest.files.length,51);
  assert.deepEqual(result.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json')));
  assert.equal(Object.keys(PATCHED_SDK_PINS).length,19);
  assert.equal(hash(PATCHED_SDK_ROOT+'/pnpm-lock.yaml'),hash('functions-employee-link/pnpm-lock.yaml'));
  assert.equal(hash(root+'/node.stdout'),'6600b633810b0b0d3da5a92a178dc7a74c98cf8f779278b72f8289c6f3683612'); // Consumed successful run, never reuse.
});
test('every pinned patched SDK entry and dependency metadata mutation denies without selecting an older tree',()=>{
  for(const name of Object.keys(PATCHED_SDK_PINS))
    assert.throws(()=>verifyPatchedReconciliationInputs(p=>p===name?Buffer.from('PRIVATE altered bytes'):fs.readFileSync(PATCHED_SDK_ROOT+'/'+p)),/^Error: P8_RECONCILIATION_SDK_DENIED$/);
});
test('new runner pins exact patched closure, parses and refuses unapproved/wrong-context execution before workspace or SDK',()=>{
  const before=evidence();
  assert.equal(hash(node),'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4');
  assert.equal(hash(pwsh),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const file='tools/package8-patched-reconciliation-sdk-run.ps1',text=fs.readFileSync(file,'utf8');
  for(const p of ['tools/package8-patched-reconciliation-sdk-check.mjs','tools/package8-reconciliation-source.mjs',
    'PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json','tools/package8-ordinary-history-sdk-check.mjs',
    'tools/package8-native-sdk-network-deny.mjs'])assert.ok(text.includes(hash(p)),p);
  for(const token of ["'offline' 10000 1048576","'node' 30000 65536","--emit-patched-reconciliation-source",'Require-Absent $root',
    '[IO.FileMode]::CreateNew','[IO.FileShare]::None','Require-ExactWorkspaceAcl $retained','Require-ExactWorkspaceAcl $root'])assert.ok(text.includes(token),token);
  assert.ok(text.includes(root.replaceAll('/','\\')));assert.doesNotMatch(text,/Remove-Item|Invoke-WebRequest|pnpm|npm |Start-Process|gcloud|java\.exe/);
  const checker=fs.readFileSync('tools/package8-patched-reconciliation-sdk-check.mjs','utf8');
  assert.ok(checker.indexOf('installNativeSdkNetworkDeny(slots)')<checker.indexOf('external[spec]=loadSdk(spec)'));
  assert.ok(checker.includes('appApi.deleteApp(app)'));assert.ok(checker.includes('guard.blocked()!==0'));
  assert.doesNotMatch(checker,/getAccessToken|cert\(|applicationDefault\(|fetch\(/);
  const parse=spawnSync(pwsh,['-NoProfile','-Command',"$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+file+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parse.status,0);assert.equal(parse.stderr,'');assert.equal(parse.stdout.trim(),'PARSER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-File',file],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_RECONCILIATION_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  const wrong=spawnSync(node,['tools/package8-patched-reconciliation-sdk-check.mjs','--approved-reconciliation-sdk'],{
    encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot,GCLOUD_PROJECT:'wrong-project'}});
  assert.equal(wrong.status,1);assert.equal(wrong.stderr,'');assert.equal(wrong.stdout.trim(),'P8_RECONCILIATION_SDK_FAIL|GUARD');
  assert.deepEqual(evidence(),before);
});
