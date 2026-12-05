// Dependency-free tests: no retained SDK import or approved probe execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {installNativeSdkNetworkDeny} from '../tools/package8-native-sdk-network-deny.mjs';
import {verifyNativeSdkInputs} from '../tools/package8-closed-native-sdk-check.mjs';
const node='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url),'utf8');
const hash=p=>createHash('sha256').update(fs.readFileSync(new URL('../'+p,import.meta.url))).digest('hex');
test('network/process deny port never delegates and cannot be overwritten; malformed slots fail closed',()=>{
  let invoked=0;const owner={connect(){invoked++;return 'sensitive';},spawn(){invoked++;}};
  const guard=installNativeSdkNetworkDeny([{owner,key:'connect'},{owner,key:'spawn'}]);
  assert.throws(()=>owner.connect('sensitive'),/^Error: NATIVE_SDK_NETWORK_OR_PROCESS_DENIED$/);
  assert.throws(()=>new owner.spawn(),/^Error: NATIVE_SDK_NETWORK_OR_PROCESS_DENIED$/);
  assert.equal(invoked,0);assert.equal(guard.blocked(),2);assert.ok(Object.isFrozen(guard));
  assert.throws(()=>{owner.connect=()=>{};},TypeError);
  assert.throws(()=>Object.defineProperty(owner,'connect',{value:()=>{}}),TypeError);
  for(const value of [null,[],[{}],[{owner:{},key:'connect'}],Array(81).fill({owner,key:'connect'})])assert.throws(()=>installNativeSdkNetworkDeny(value));
});
test('consumed closed SDK probe rejects changed server source and retains its exact historical launcher pins',()=>{
  assert.throws(()=>verifyNativeSdkInputs(),/^Error: P8_CLOSED_NATIVE_SDK_DENIED$/);
  const manifest=JSON.parse(read('PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json'));
  assert.equal(manifest.files.length,45);assert.equal(manifest.callableNames.length,10);
  const runner=read('tools/package8-closed-native-sdk-run.ps1'),checker=read('tools/package8-closed-native-sdk-check.mjs');
  for(const file of ['tools/package8-closed-native-sdk-check.mjs','tools/package8-native-sdk-network-deny.mjs'])assert.ok(runner.includes(hash(file)),file);
  assert.ok(runner.includes('91d7426b7d55295f2b853c6611c73385b49a2b2753881df4ff842cce389a36eb'));
  assert.notEqual(hash('tools/package8-linked-field-candidate-source.py'),'91d7426b7d55295f2b853c6611c73385b49a2b2753881df4ff842cce389a36eb');
  assert.ok(runner.includes('061039c3ff57f549117115667ef10b51005127df4d8ffdd43942b29a174abfbc'));
  assert.notEqual(hash('PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json'),'061039c3ff57f549117115667ef10b51005127df4d8ffdd43942b29a174abfbc');
  assert.ok(checker.indexOf('installNativeSdkNetworkDeny(slots)')<checker.indexOf('external[spec]=loadSdk(spec)'));
  assert.ok(checker.includes("read(root,'offline.stdout',1048576)"));
  for(const marker of ["'offline' 10000 1048576","'node' 30000 65536","@('-I','-B','-c',$command)",
    "[IO.FileMode]::CreateNew","[IO.FileShare]::None","Require-ExactWorkspaceAcl $retained;Require-Absent $root",
    "'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled'","'FIREBASE_CONFIG'='{\"projectId\":\"demo-pal-linked-field-closed-native-sdk\"}'"])
    assert.ok(runner.includes(marker),marker);
  assert.doesNotMatch(runner,/Remove-Item|Invoke-WebRequest|npm|pnpm|firebase\.exe|java\.exe|ApprovedCatalogRun|Start-Process/);
  assert.doesNotMatch(checker,/getAccessToken|cert\(|applicationDefault\(|fetch\(/);
});
test('native parser and both refusal guards stop before SDK resolution/workspace creation',()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-closed-native-sdk-r01';
  const nextRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-closed-native-sdk-r02';
  // After the one approved execution, preserved evidence must not make refusal
  // checks fail merely because the create-new execution root now exists.
  const snapshot=()=>[root,nextRoot].map(directory=>!fs.existsSync(directory)?null:Object.fromEntries(['offline.stdout','offline.stderr','offline.result.json',
    'node.stdout','node.stderr','node.result.json','sdk-check.lock'].map(name=>[name,
      createHash('sha256').update(fs.readFileSync(directory+'/'+name)).digest('hex')])));
  const before=snapshot();
  assert.equal(createHash('sha256').update(fs.readFileSync(node)).digest('hex'),'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4');
  assert.equal(createHash('sha256').update(fs.readFileSync(pwsh)).digest('hex'),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const parse=spawnSync(pwsh,['-NoProfile','-Command',"$tokens=$null;$errors=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) 'tools/package8-closed-native-sdk-run.ps1'),[ref]$tokens,[ref]$errors);if($errors.Count){exit 1};'PARSER_PASS'"],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parse.status,0,parse.stderr);assert.equal(parse.stdout.trim(),'PARSER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-File','tools/package8-closed-native-sdk-run.ps1'],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_CLOSED_NATIVE_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED');
  for(const args of [[],['--approved-closed-native-sdk']]){
    const result=spawnSync(node,['tools/package8-closed-native-sdk-check.mjs',...args],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,GCLOUD_PROJECT:'wrong-project'}});
    assert.equal(result.status,1);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'P8_CLOSED_NATIVE_SDK_FAIL|GUARD');
  }
  assert.deepEqual(snapshot(),before);
});
