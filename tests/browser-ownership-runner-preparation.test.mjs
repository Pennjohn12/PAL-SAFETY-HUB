import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const root=fileURLToPath(new URL('../',import.meta.url));
const file=path.join(root,'tools/package8-browser-ownership-run.ps1'),source=fs.readFileSync(file,'utf8');
const host='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
test('browser launcher pins source helpers rules toolchain and exact scope without reusing consumed profile',()=>{
  for(const name of ['tools/package8-browser-sdk-smoke.mjs','tools/package8-browser-rule-evidence.mjs',
    'tests/security-emulator/package8-linked-field-browser.emulator.test.mjs','tests/security-emulator/package8-linked-field-browser-matrix.mjs',
    'tests/rules-affected-keys-fixture-ownership.mjs','firestore.linked-field.candidate.rules',
    'tools/package8-field-read-transaction-run.ps1','tools/package8-current-source-registry-validation.ps1',
    'tools/package8-sdk14-transaction-run.ps1','tools/package9-factor-transaction-emulator-run.ps1',
    'tools/package8-owned-local-service.ps1','tools/rules-affected-keys-run-lock.ps1']){
    const b=fs.readFileSync(path.join(root,name));assert.ok(source.includes(createHash('sha256').update(b).digest('hex')),name+' SHA');assert.ok(source.includes(String(b.length)),name+' length');
  }
  assert.match(source,/demo-pal-linked-field-browser-ownership/);assert.match(source,/127\.0\.0\.1:8096/);
  assert.match(source,/\$ports=@\(8096,4416,9150,8285\)/);
  assert.doesNotMatch(source,/pal-safety-hub-staging|pal-safety-hub['"]|firebase\.exe|pnpm\.mjs|Invoke-WebRequest|Remove-Item|--force/);
});
test('whole-tree supervision, exact lock cleanup, bounded streams and exact successful evidence remain required',()=>{
  for(const token of ['PAL_BROWSER_RULES_SUPERVISOR_PID','SUPERVISOR_REQUIRED',"'emulator' 180000 2097152 $envOuter",
    "'emulator' 90000 2097152 $environment","'offline' 15000 4096 $environment",'Get-BrowserListenerReason',
    'Require-BrowserJavaListeners $service','Stop-OwnedLocalService $service','Remove-OwnedRulesAffectedKeysRunLock',
    'P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS','LOCK_AND_EVIDENCE_PRESERVED'])assert.ok(source.includes(token),token);
  assert.ok(source.indexOf('New-RulesAffectedKeysRunLock $control')<source.indexOf('$stage=\'JAVA_START\''));
  assert.match(source,/if\(\$uncertain\)\{\$lock.Stream.Dispose\(\)\}/);
  assert.match(source,/\$parentProcess.ExecutablePath -ceq/);
  assert.match(source,/if\(\$listenerReason -ceq 'PASS'\)\{Require-BrowserJavaListeners \$service;\$ready=\$true;break\}/);
  assert.match(source,/if\(\$listenerReason -cne 'PORT'\)\{throw 'LISTENER_BINDING'\}/);
  assert.match(source,/\$stage='POSTFLIGHT';Require-BrowserSources/);
});
test('actual PowerShell listener classifier denies wrong owner address ports type and internal-port drift without opening listeners',()=>{
  const script=String.raw`
    $ErrorActionPreference='Stop';Set-StrictMode -Version Latest
    $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('${file.replaceAll("'","''")}',[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'PARSE'}
    $f=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-BrowserListenerReason'},$false))
    if($f.Count -ne 1){throw 'DEFINITION'};. ([scriptblock]::Create($f[0].Extent.Text))
    function Rows { @(@(8096,9150,8285,38961)|ForEach-Object{[pscustomobject]@{LocalPort=[int]$_;OwningProcess=[long]4321;LocalAddress='127.0.0.1'}}) }
    if((Get-BrowserListenerReason (Rows) 4321) -cne 'PASS'){throw 'VALID'}
    if((Get-BrowserListenerReason (Rows) 4321 38961) -cne 'PASS'){throw 'VALID_LATCH'}
    $rows=Rows;$rows[0].OwningProcess=1111;if((Get-BrowserListenerReason $rows 4321) -cne 'OWNER'){throw 'OWNER'}
    $rows=Rows;$rows[0].LocalAddress='0.0.0.0';if((Get-BrowserListenerReason $rows 4321) -cne 'ADDRESS'){throw 'ADDRESS'}
    $rows=Rows;if((Get-BrowserListenerReason $rows[0..2] 4321) -cne 'PORT'){throw 'MISSING_INTERNAL'}
    $rows=Rows;$rows[3].LocalPort=4416;if((Get-BrowserListenerReason $rows 4321) -cne 'PORT'){throw 'HUB'}
    $rows=Rows;if((Get-BrowserListenerReason ($rows+$rows[0]) 4321) -cne 'PORT'){throw 'DUPLICATE'}
    $rows=Rows;if((Get-BrowserListenerReason $rows 4321 38962) -cne 'INTERNAL_CHANGED'){throw 'DRIFT'}
    $rows=Rows;$rows[0].LocalPort='sensitive';if((Get-BrowserListenerReason $rows 4321) -cne 'MODEL'){throw 'TYPE'}
    if((Get-BrowserListenerReason @([pscustomobject]@{LocalPort=8096}) 4321) -cne 'MODEL'){throw 'SHAPE'}
    Write-Output 'BROWSER_LISTENER_MODEL_PASS'
  `;
  const child=spawnSync(host,['-NoProfile','-Command',script],{encoding:'utf8',timeout:10000,maxBuffer:32768,windowsHide:true});
  assert.equal(child.status,0,child.stderr);assert.equal(child.stderr,'');assert.equal(child.stdout.trim(),'BROWSER_LISTENER_MODEL_PASS');
});
test('actual closed approval guard refuses before any new evidence path creation',()=>{
  const paths=['pal-p8-browser-ownership-r01','pal-p8-browser-ownership-supervisor-r01'].map(n=>'C:/Users/JVPAN/AppData/Local/Temp/'+n);
  assert.ok(paths.every(p=>!fs.existsSync(p)));
  for(const [args,expected] of [[[],'SPECIFIC_APPROVAL_REQUIRED'],
    [['-ApprovedBrowserRules','-Worker','-Executor','CONTROL_ROOM'],'SUPERVISOR_REQUIRED']]){
    const child=spawnSync(host,['-NoProfile','-File',file,...args],{env:{...process.env,PAL_BROWSER_RULES_SUPERVISOR_PID:''},encoding:'utf8',timeout:10000,maxBuffer:32768,windowsHide:true});
    assert.equal(child.status,1);assert.equal(child.stderr,'');assert.equal(child.stdout.trim(),'P8_BROWSER_RULES_STOP|'+expected);
  }
  assert.ok(paths.every(p=>!fs.existsSync(p)));
});
