// Dependency-free metadata/guard/parser checks; never approved SDK execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyReconciliationInputs} from '../tools/package8-reconciliation-sdk-check.mjs';
const node='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-r01';
const hash=file=>createHash('sha256').update(fs.readFileSync(file)).digest('hex');

test('exact source-only child invocation emits the closed bundle within cap with no workspace or external SDK execution',()=>{
  assert.equal(hash(node),'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4');
  const before=fs.existsSync(root),result=spawnSync(node,['tools/package8-reconciliation-source.mjs','--emit-patched-reconciliation-source'],{
    encoding:'utf8',timeout:10000,maxBuffer:1048576,windowsHide:true,env:{SystemRoot:process.env.SystemRoot}});
  assert.equal(result.status,0);assert.equal(result.stderr,'');assert.ok(Buffer.byteLength(result.stdout)<1048576);
  const bundle=JSON.parse(result.stdout);assert.equal(Object.keys(bundle.files).length,51);
  assert.deepEqual(bundle.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json','utf8')));
  assert.equal(fs.existsSync(root),before);
});

test('consumed reconciliation checker refuses changed dependency inputs and runner retains historical pins and guard-before-import order',()=>{
  assert.throws(()=>verifyReconciliationInputs(),/^Error: RECONCILIATION_SOURCE_DENIED$/);
  const runner=fs.readFileSync('tools/package8-reconciliation-sdk-run.ps1','utf8');
  assert.ok(runner.includes('283183260dcf29c01adfcf1b26e169a170b7bafeb11f5f6d69248b3e4cb77196'));
  assert.ok(!runner.includes(hash('tools/package8-reconciliation-source.mjs')));
  for(const file of ['tools/package8-reconciliation-sdk-check.mjs',
    'tools/package8-ordinary-history-sdk-check.mjs','tools/package8-native-sdk-network-deny.mjs',
    'PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_SOURCE_MANIFEST.json'])assert.ok(runner.includes(hash(file)),file);
  for(const text of ["'offline' 10000 1048576","'node' 30000 65536","[IO.FileMode]::CreateNew","[IO.FileShare]::None",
    'Require-ExactWorkspaceAcl $retained;Require-Absent $root',"'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled'",
    "'FIREBASE_CONFIG'='{\"projectId\":\"demo-pal-reconciliation-sdk\"}'"])assert.ok(runner.includes(text),text);
  assert.doesNotMatch(runner,/python|Remove-Item|Invoke-WebRequest|npm|pnpm|firebase\.exe|java\.exe|Start-Process/);
  const check=fs.readFileSync('tools/package8-reconciliation-sdk-check.mjs','utf8');
  assert.ok(check.indexOf('installNativeSdkNetworkDeny(slots)')<check.indexOf('external[spec]=loadSdk(spec)'));
  assert.ok(check.includes('appApi.deleteApp(app)'));assert.ok(check.includes('guard.blocked()!==0'));
  assert.doesNotMatch(check,/getAccessToken|cert\(|applicationDefault\(|fetch\(/);
});

test('reconciliation runner parses and unapproved or wrong-context invocations refuse before SDK and workspace creation',()=>{
  assert.equal(hash(node),'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4');
  assert.equal(hash(pwsh),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const snapshot=()=>!fs.existsSync(root)?null:fs.readdirSync(root).sort().map(name=>{
    const file=root+'/'+name;return[name,fs.lstatSync(file).isFile()?hash(file):'directory'];});
  const before=snapshot();
  const parse=spawnSync(pwsh,['-NoProfile','-Command',"$tokens=$null;$errors=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) 'tools/package8-reconciliation-sdk-run.ps1'),[ref]$tokens,[ref]$errors);if($errors.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parse.status,0);assert.equal(parse.stderr,'');assert.equal(parse.stdout.trim(),'PARSER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-File','tools/package8-reconciliation-sdk-run.ps1'],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_RECONCILIATION_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  for(const args of [[],['--approved-reconciliation-sdk']]){
    const result=spawnSync(node,['tools/package8-reconciliation-sdk-check.mjs',...args],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,GCLOUD_PROJECT:'wrong-project'}});
    assert.equal(result.status,1);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'P8_RECONCILIATION_SDK_FAIL|GUARD');
  }
  assert.deepEqual(snapshot(),before);
});
