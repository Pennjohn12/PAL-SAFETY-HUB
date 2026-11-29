// Pure PowerShell definitions with synthetic process records. No process under
// test is spawned/stopped; no SDK, emulator, evidence write or cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
assert.equal(createHash('sha256').update(fs.readFileSync(pwsh)).digest('hex'),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
const helper='tools/package8-reconciliation-process-diagnostic.ps1';
const setup=`$ErrorActionPreference='Stop';Set-StrictMode -Version Latest;. ./${helper};
function Require-OwnedFile($path,$length,$hash){if((Get-Item $path).Length -ne $length -or (Get-FileHash $path).Hash.ToLowerInvariant() -cne $hash){throw 'MODEL_PIN_DENIED'}};
$script:receipt=$null;$script:target=$null;
function Write-Sdk14ProcessReceipt($path,$value){$script:target=$path;$script:receipt=$value};
function New-ModelProcess($id,$state){$p=[pscustomobject]@{Id=$id;HasExited=$state};$p|Add-Member ScriptMethod Dispose {};return $p};
`;
function check(body){
  const r=spawnSync(pwsh,['-NoProfile','-Command',setup+body+"; 'MODEL_PASS'"],{encoding:'utf8',windowsHide:true,timeout:10000});
  assert.equal(r.status,0,'fixed process-observation model failed');assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'MODEL_PASS');
}
test('exact reviewed existence predicate can flag an exited record; fixed observation preserves rejection instead of claiming a pass',()=>check(`
function Get-Process($Id,$ErrorAction){New-ModelProcess $Id $true};
$tracked=@(101,102);$process=[pscustomobject]@{Id=101};
$remaining=@($tracked|Where-Object{$_ -ne $process.Id -and (Get-Process -Id $_ -ErrorAction SilentlyContinue)});
if($remaining.Count -ne 1){throw 'MODEL_NOT_REPRODUCED'};
$script:stops=0;function Stop-ExactTree($id,$tracked){$script:stops++};
$definition=Get-ReconciliationObservedProcessDefinition './tools/package8-current-source-registry-validation.ps1';
$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseInput($definition,[ref]$t,[ref]$e);
$branches=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if($remaining.Count)')},$true));
if($branches.Count -ne 1){throw 'MODEL_BRANCH'};$stdout='C:\\synthetic\\emulator.stdout';
$denied=$false;try{& ([scriptblock]::Create($branches[0].Extent.Text))}catch{$denied=$_.Exception.Message -ceq 'PROCESS_DESCENDANT_REMAINS'};
if(-not $denied -or $script:stops -ne 1 -or $script:receipt.exitedCount -ne 1 -or $script:receipt.liveCount -ne 0){throw 'MODEL_GATE_RELAXED'};
`));
test('fixed observation separates live exited absent and unknown states without raw process details',()=>check(`
function Get-Process($Id,$ErrorAction){
 if($Id -eq 201){return New-ModelProcess $Id $false};if($Id -eq 202){return New-ModelProcess $Id $true};
 if($Id -eq 203){$r=[Management.Automation.ErrorRecord]::new([Exception]::new('PRIVATE'),'NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.GetProcessCommand',[Management.Automation.ErrorCategory]::ObjectNotFound,$null);throw $r};
 if($Id -eq 204){throw 'PRIVATE'};if($Id -eq 205){return New-ModelProcess 999 $false};return New-ModelProcess $Id 'PRIVATE';
};
$v=Get-ReconciliationDescendantObservation @(201,202,203,204,205,206);
if($v.trackedCount -ne 6 -or $v.liveCount -ne 1 -or $v.exitedCount -ne 1 -or $v.absentCount -ne 1 -or $v.unavailableCount -ne 3){throw 'MODEL_COUNTS'};
$json=$v|ConvertTo-Json -Compress;if($json.Contains('PRIVATE') -or $json.Contains('201') -or $json.Contains('999')){throw 'MODEL_DISCLOSURE'};
if(@($v.PSObject.Properties).Count -ne 7){throw 'MODEL_SCHEMA'};
`));
test('diagnostic binds one pinned failure branch only; original cap timeout stop drain and result body is byte-for-byte retained',()=>check(`
$path='./tools/package8-current-source-registry-validation.ps1';$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$t,[ref]$e);
$old=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-BoundedCapped'},$false))[0].Extent.Text;
$new=Get-ReconciliationObservedProcessDefinition $path;
$insert='Write-ReconciliationProcessObservation $remaining $stdout;';
if($new.Replace($insert,'') -cne $old){throw 'MODEL_EXTRA_CHANGE'};
if(([regex]::Matches($new,[regex]::Escape($insert))).Count -ne 1){throw 'MODEL_INSERTION_COUNT'};
$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseInput($new,[ref]$t,[ref]$e);if($e.Count){throw 'MODEL_PARSE'};
function Require-OwnedFile($path,$length,$hash){throw 'MODEL_PIN_DENIED'};
$denied=$false;try{$null=Get-ReconciliationObservedProcessDefinition $path}catch{$denied=$_.Exception.Message -ceq 'MODEL_PIN_DENIED'};if(-not $denied){throw 'MODEL_PIN_BYPASS'};
`));
test('invalid diagnostic identities and stream names refuse; receipt uses only exact emulator stream suffix',()=>check(`
foreach($ids in @(@(0),@(-1),@(10,10))){$denied=$false;try{$null=Get-ReconciliationDescendantObservation $ids}catch{$denied=$true};if(-not $denied){throw 'MODEL_INPUT_ACCEPTED'}};
function Get-Process($Id,$ErrorAction){New-ModelProcess $Id $false};
Write-ReconciliationProcessObservation @(301) 'C:\\synthetic\\emulator.stdout';
if($script:target -cne 'C:\\synthetic\\emulator.stdout.process-observation.json' -or $script:receipt.liveCount -ne 1){throw 'MODEL_RECEIPT'};
$denied=$false;try{Write-ReconciliationProcessObservation @(301) 'C:\\synthetic\\other.stdout'}catch{$denied=$true};if(-not $denied){throw 'MODEL_PATH_ACCEPTED'};
`));
