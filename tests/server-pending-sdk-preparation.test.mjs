// Metadata/resolution and guard refusals ONLY; no SDK import or initialization.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyServerPendingInputs} from '../tools/package8-server-pending-sdk-check.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const runner='tools/package8-server-pending-sdk-run.ps1',root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-server-pending-sdk-r01';
// The approved r01 invocation is consumed. Guard checks must preserve its evidence.
const evidence=()=>Object.fromEntries(['offline.stdout','offline.stderr','offline.result.json','node.stdout','node.stderr','node.result.json','sdk-check.lock'].map(name=>[name,hash(fs.readFileSync(`${root}/${name}`))]));
const preserved=evidence();
const requirePreserved=()=>assert.deepEqual(evidence(),preserved);
test('default metadata verifies current54-file source and retained SDK pins while preserving consumed evidence',()=>{
  requirePreserved();const b=verifyServerPendingInputs();
  assert.equal(b.manifest.files.length,54);assert.equal(b.manifest.callableNames.length,17);
  assert.deepEqual(b.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json')));requirePreserved();
});
test('native launcher parser and unapproved checker/refusal stop before SDK and preserve consumed evidence',()=>{
  assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');requirePreserved();
  const cmd="$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'";
  let r=spawnSync(pwsh,['-NoProfile','-Command',cmd],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'PARSER_PASS');
  r=spawnSync(pwsh,['-NoProfile','-File',runner],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'P8_SERVER_PENDING_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  r=spawnSync(process.execPath,['tools/package8-server-pending-sdk-check.mjs'],{encoding:'utf8',windowsHide:true,timeout:10000,env:{SystemRoot:process.env.SystemRoot}});
  assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'P8_SERVER_PENDING_SDK_FAIL|GUARD');requirePreserved();
});
test('prepared single-run boundary pins exact source/checker/qualifier and retains existing guard process limits and evidence',()=>{
  const s=fs.readFileSync(runner,'utf8'),check=fs.readFileSync('tools/package8-server-pending-sdk-check.mjs','utf8');
  for(const file of ['tools/package8-server-pending-sdk-check.mjs','tools/package8-server-pending-source.mjs',
    'tools/package8-server-pending-sdk-qualifier.mjs','PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json'])assert.ok(s.includes(hash(fs.readFileSync(file))),file);
  for(const token of ['10000 1048576','30000 65536','Initialize-SecureWorkspace','sdk-check.lock','Require-Absent $root','Invoke-Sdk14Process','--approved-server-pending-sdk'])assert.ok(s.includes(token),token);
  for(const token of ['installNativeSdkNetworkDeny','guard.blocked()!==0','appApi.deleteApp(app)','SEVENTEEN_DISABLED_EXPORTS','demo-pal-server-pending-sdk'])assert.ok(check.includes(token),token);
  assert.doesNotMatch(s,/Remove-Item|Invoke-WebRequest|firebase\.exe|pnpm |npm /);
  requirePreserved();
});

test('consumed server-pending SDK evidence credits only exact disabled composition and preserves receipts',()=>{
  assert.equal(preserved['offline.stdout'],'40f8d79d543099beca091d3da0ff4d5308efa84992c35bb47d533fd4d120142a');
  assert.equal(preserved['offline.result.json'],'d1d1a0a2c3b716a1afa3b3816573d61ca567a05f5acf688f104c5be0f49e47f0');
  assert.equal(preserved['node.result.json'],'d20648f48f8c58d3c0eff56f1ca8cec99735195fb128e4075faaff5f1f2d917c');
  assert.equal(preserved['node.stdout'],'8c9c0ef051793bba8501f1951236319e368e86a579e583838a2d0bdc12858a17');
  for(const name of ['offline','node']){const r=JSON.parse(fs.readFileSync(`${root}/${name}.result.json`));assert.equal(r.state,'RETURNED');assert.equal(r.exitCode,0);assert.equal(r.stderrBytes,0);assert.equal(fs.statSync(`${root}/${name}.stderr`).size,0);}
  assert.equal(fs.readFileSync(`${root}/node.stdout`,'utf8').trim(),'P8_SERVER_PENDING_SDK_PASS|SEVENTEEN_DISABLED_EXPORTS|NO_REQUEST_ATTEMPTS|APP_DISPOSED');
  const historical=JSON.parse(fs.readFileSync(`${root}/offline.stdout`)).manifest,current=verifyServerPendingInputs().manifest;
  assert.deepEqual(historical,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json')));
  assert.notDeepEqual(current,historical); // Old pass is not current-byte qualification.
  requirePreserved();
});
