import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const file=new URL('../tools/package8-field-read-transaction-run.ps1',import.meta.url);
const source=fs.readFileSync(file,'utf8');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
function invoke(args){return spawnSync(pwsh,['-NoProfile','-File',fileURLToPath(file),...args],
  {encoding:'utf8',timeout:15000,windowsHide:true});}

test('no approval or mixed modes stop before any helper import or resource mutation',()=>{
  for(const args of [[],['-ApprovedDemoRun'],['-ApprovedDemoRun','-PreparationSelfTest','-Executor','CONTROL_ROOM']]){
    const child=invoke(args);assert.equal(child.status,1);assert.equal(child.stderr,'');
    assert.equal(child.stdout.trim(),'P8_FIELD_READ_STOP|SPECIFIC_APPROVAL_REQUIRED');
  }
});
test('actual pinned helper imports and new evidence/tree/quoting checks run without CLI, SDK import, lock or workspace',()=>{
  const paths=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-transactions-r03',
    'C:/Users/JVPAN/AppData/Local/Temp/pal-rules-affected-keys-r01.lock'];
  const before=paths.map(path=>fs.existsSync(path));
  const child=invoke(['-PreparationSelfTest','-Executor','CONTROL_ROOM']);
  assert.equal(child.status,0,child.stdout);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_READ_PREPARATION_SELFTEST_PASS');
  assert.deepEqual(paths.map(path=>fs.existsSync(path)),before);
  assert.ok(source.indexOf('if($PreparationSelfTest)')<source.indexOf("$stage='SDK';Require-FieldReadSdk"));
});
test('version environment uses prior successful CLI separation without mutating emulator overrides',()=>{
  // Evaluate only this pure definition; no runner main, CLI or SDK invocation.
  const command=`$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${fileURLToPath(file).replaceAll("'","''")}',[ref]$tokens,[ref]$errors);
    if($errors.Count){exit 1};$definition=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-FieldReadVersionEnvironment'},$false));
    if($definition.Count -ne 1){exit 2};. ([scriptblock]::Create($definition[0].Extent.Text));
    $original=@{'FIRESTORE_EMULATOR_BINARY_PATH'='synthetic-jar';'PATH'='synthetic-fixed-system-path';'HOME'='synthetic-isolated-home'};
    $cli=Get-FieldReadVersionEnvironment $original 'cli';$node=Get-FieldReadVersionEnvironment $original 'node';
    if($cli.ContainsKey('FIRESTORE_EMULATOR_BINARY_PATH') -or $node['FIRESTORE_EMULATOR_BINARY_PATH'] -cne 'synthetic-jar' -or $original['FIRESTORE_EMULATOR_BINARY_PATH'] -cne 'synthetic-jar'){exit 3};
    if($cli['PATH'] -cne $original['PATH'] -or $cli['HOME'] -cne $original['HOME']){exit 4};
    $denied=$false;try{$null=Get-FieldReadVersionEnvironment $original 'unknown'}catch{$denied=$true};if(-not $denied){exit 5};Write-Output 'VERSION_ENVIRONMENT_MODEL_PASS'`;
  const child=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',timeout:15000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'VERSION_ENVIRONMENT_MODEL_PASS');
  assert.match(source,/pal-p8-field-read-transactions-r03/);
  assert.doesNotMatch(source,/pal-p8-field-read-transactions-r01|pal-p8-field-read-transactions-r02/);
  const launch=source.indexOf("$stage='EMULATOR'");
  assert.ok(source.indexOf('Require-OwnedFile (Join-Path $cache',launch)<source.indexOf('$emulatorInvoked=$true',launch));
  assert.match(source,/1024 \$versionEnvironment/);
  assert.match(source,/Get-FieldReadVersionEnvironment \$environment \$entry\[2\]/);
});
test('distinct launcher pins old helpers only as definitions and enforces exact SDK gate before lock or child',()=>{
  assert.match(source,/330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908/);
  assert.match(source,/4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01/);
  assert.match(source,/\.Extent\.Text,'\\Afunction\\s\+'/);
  assert.doesNotMatch(source,/Invoke-WebRequest|Invoke-RestMethod|npm install|pnpm install|gcloud|firebase deploy|Remove-Item|Start-Process|Get-ChildItem/);
  assert.ok(source.indexOf("$stage='SDK';Require-FieldReadSdk")<source.indexOf("$stage='LOCK'"));
  assert.ok(source.indexOf('if($ReadOnlyPreflight)')<source.indexOf("$stage='LOCK'"));
  assert.match(source,/SDK_PREREQUISITE_MISSING/);
  assert.match(source,/demo-pal-package8-field-read-transactions/);
  assert.match(source,/\$ports=@\(8095,4415,9150,8285\)/);
  assert.match(source,/--only','firestore'/);assert.match(source,/180000 2097152 \$environment/);
  assert.match(source,/New-RulesAffectedKeysRunLock/);assert.match(source,/Remove-OwnedRulesAffectedKeysRunLock/);
  assert.match(source,/Initialize-SecureWorkspace \$root/);assert.match(source,/Require-ExactWorkspaceAcl \$jdk/);
  assert.match(source,/\$emulatorInvoked -and -not \$childReturned/);assert.match(source,/exit 97/);
  assert.match(source,/pal-p8-script-policy-3139c79-r03\\candidate/);
  assert.match(source,/941ca2935b8a17ab01e758f9b956a430563f053a8a6c299b625d630dc409c1ed/);
  assert.match(source,/Require-ExactWorkspaceAcl \(Split-Path \$sdk -Parent\)/);
  assert.doesNotMatch(source,/pal-p8-current-source-sdk14-probe-8de4d9b|pal-p8-field-read-sdk14-r05/);
  const fixture=fs.readFileSync(new URL('./security-emulator/package8-field-read-transactions.emulator.test.mjs',import.meta.url),'utf8');
  assert.match(fixture,/sdkRequire\.resolve\(name\)/);
  assert.match(fixture,/fs\.realpathSync\(workspace\)/);
  assert.ok(fixture.indexOf('sdkRequire.resolve(name)')<fixture.indexOf("sdkRequire('firebase-admin/app')"));
});
