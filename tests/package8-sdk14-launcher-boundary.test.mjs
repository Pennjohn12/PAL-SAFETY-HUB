import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const file = new URL('../tools/package8-sdk14-transaction-run.ps1', import.meta.url);
const source = fs.readFileSync(file, 'utf8');
const pwsh = 'C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';

test('missing approval cannot start main or touch an emulator', () => {
  const result = spawnSync(pwsh, ['-NoProfile','-File',fileURLToPath(file)], {encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.status, 1);
  assert.equal(result.stdout.trim(), 'P8_SDK14_DEMO_STOP|SPECIFIC_APPROVAL_REQUIRED');
  assert.equal(result.stderr, '');
});

test('actual helper/type imports, all fixed pins, quoting, tree and strict evidence self-test pass without a run', () => {
  const root = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk14-transactions-r04';
  const lock = 'C:/Users/JVPAN/AppData/Local/Temp/pal-rules-affected-keys-r01.lock';
  const offlineRoot = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk14-offline-diagnostic-r02';
  const before = [fs.existsSync(root),fs.existsSync(lock),fs.existsSync(offlineRoot)];
  const result = spawnSync(pwsh, ['-NoProfile','-File',fileURLToPath(file),'-PreparationSelfTest','-Executor','CONTROL_ROOM'], {encoding:'utf8',timeout:15000,windowsHide:true});
  assert.equal(result.status, 0, result.stdout);
  assert.equal(result.stdout.trim(), 'P8_SDK14_LAUNCHER_PREPARATION_SELFTEST_PASS');
  assert.equal(result.stderr, '');
  assert.deepEqual([fs.existsSync(root),fs.existsSync(lock),fs.existsSync(offlineRoot)], before);
  assert.ok(source.indexOf('if($PreparationSelfTest)') < source.indexOf("$stage='LOCK'"));
});

test('main reuses caches only, isolates credentials, bounds processes and preserves evidence', () => {
  assert.doesNotMatch(source, /Invoke-WebRequest|Invoke-BoundedJdkDownload|pnpm|npm_config_registry|firebase deploy|gcloud|Remove-Item/);
  assert.match(source, /New-RulesAffectedKeysRunLock/);
  assert.match(source, /Remove-OwnedRulesAffectedKeysRunLock/);
  assert.match(source, /Initialize-SecureWorkspace \$root/);
  assert.ok(/'FIREBASE_EMULATORS_PATH'=\$cache/.test(source), 'fixed emulator cache');
  assert.ok(/'FIRESTORE_EMULATOR_BINARY_PATH'=/.test(source), 'fixed emulator binary');
  assert.match(source, /--only','firestore'/);
  assert.match(source, /demo-pal-package8-sdk14-transactions/);
  assert.match(source, /180000 2097152 \$environment/);
  assert.match(source, /Require-ExactWorkspaceAcl \$jdk/);
  assert.match(source, /Require-TrustedAcl 'JAVA' \$java/);
  assert.match(source, /childReturned=\$true/);
  assert.match(source, /\$emulatorInvoked -and -not \$childReturned/);
  assert.match(source, /if\(\$portsFailed\)/);
  assert.match(source, /exit 97/);
  assert.match(source, /StdoutLength|offline\.stdout/);
  assert.ok(source.indexOf("$stage='OFFLINE_CHECK'") < source.indexOf("$stage='EMULATOR'"));
  assert.ok(source.indexOf('New-RulesAffectedKeysRunLock') < source.indexOf('Initialize-SecureWorkspace $root'));
});

test('fixed process records classify empty exits and reject sensitive or malformed data', () => {
  const model = new URL('./package8-sdk14-process-records.test.ps1', import.meta.url);
  const result = spawnSync(pwsh, ['-NoProfile','-File',fileURLToPath(model)], {encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.status, 0, result.stdout);
  assert.equal(result.stdout.trim(), 'P8_SDK14_PROCESS_RECORD_MODELS_PASS');
  assert.equal(result.stderr, '');
});

test('offline-only mode is explicit, exclusive and cannot fall through to CLI/emulator work', () => {
  for(const args of [['-ApprovedOfflineOnly'],['-ApprovedOfflineOnly','-ApprovedDemoRun','-Executor','CONTROL_ROOM']]){
    const result = spawnSync(pwsh,['-NoProfile','-File',fileURLToPath(file),...args],{encoding:'utf8',timeout:10000,windowsHide:true});
    assert.equal(result.status,1);
    assert.equal(result.stdout.trim(),'P8_SDK14_DEMO_STOP|SPECIFIC_APPROVAL_REQUIRED');
    assert.equal(result.stderr,'');
  }
  assert.ok(source.includes('$ApprovedDemoRun,$ApprovedOfflineOnly,$ApprovedCliVersionOnly,$PreparationSelfTest'));
  assert.ok(source.includes("if($ApprovedOfflineOnly){$root='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p8-sdk14-offline-diagnostic-r02'}"));
  assert.ok(source.includes("if(-not $ApprovedOfflineOnly){\n  $stage='VERSIONS'"));
  assert.ok(source.includes("$offlineCap=if($ApprovedOfflineOnly){4096}else{1024}"));
  assert.ok(source.includes("P8_SDK14_OFFLINE_DIAGNOSTIC_PASS|EVIDENCE_PRESERVED"));
  assert.ok(source.includes("Invoke-Sdk14Process $node @($offline) $root 'offline' 15000 $offlineCap $environment"));
});

test('CLI-only diagnostic has exclusive approval, fresh root, one version command and no emulator fallthrough', () => {
  for(const args of [['-ApprovedCliVersionOnly'],['-ApprovedCliVersionOnly','-ApprovedDemoRun','-Executor','CONTROL_ROOM'],
    ['-ApprovedCliVersionOnly','-ApprovedOfflineOnly','-Executor','CONTROL_ROOM']]){
    const result=spawnSync(pwsh,['-NoProfile','-File',fileURLToPath(file),...args],{encoding:'utf8',timeout:10000,windowsHide:true});
    assert.equal(result.status,1);
    assert.equal(result.stdout.trim(),'P8_SDK14_DEMO_STOP|SPECIFIC_APPROVAL_REQUIRED');
    assert.equal(result.stderr,'');
  }
  const branch=source.slice(source.indexOf("$stage='CLI_VERSION_DIAGNOSTIC'"),source.indexOf("$stage='OFFLINE_CHECK'"));
  assert.equal((branch.match(/Invoke-Sdk14Process/g)||[]).length,1);
  assert.ok(branch.includes("$cli @('--version') $root 'cli' 60000 4096 $environment"));
  assert.ok(branch.includes('}else{'));
  assert.doesNotMatch(branch,/\$node|\$java|emulators:exec|Copy-Item/);
  assert.ok(source.includes('pal-p8-sdk14-cli-version-diagnostic-r03'));
  assert.ok(source.includes('P8_SDK14_CLI_VERSION_DIAGNOSTIC_PASS|EVIDENCE_PRESERVED'));
  assert.ok(source.includes("if($ApprovedDemoRun){\n  Copy-Item -LiteralPath $jar"));
  assert.ok(branch.includes('$environment=Get-Sdk14CliDiagnosticEnvironment $root'));
  assert.ok(source.includes('15cd209c995b7d3009c91ca40892d5b8f1fb162f3e5f10716642ea278e8e0d7b'));
  assert.ok(source.includes('if($ApprovedCliVersionOnly -or $ApprovedDemoRun){Require-Sdk14SystemShell}'));
  assert.ok(source.includes("$versionTimeout=if($entry[2] -ceq 'cli'){60000}else{15000}"));
  assert.ok(source.includes("$versionEnvironment=if($entry[2] -ceq 'cli'){Get-Sdk14CliDiagnosticEnvironment $root}else{$environment}"));
  assert.ok(source.includes('if($ApprovedDemoRun){$environment=Get-Sdk14SystemEnvironment $root}'));
  assert.ok(source.includes("$cache=Join-Path $workspace 'emulator-cache'"));
  assert.ok(source.includes("$cache=Join-Path $root 'emulator-cache'"));
  assert.ok(source.includes("$stage='EMULATOR'\n  Require-OwnedFile (Join-Path $cache"));
});
