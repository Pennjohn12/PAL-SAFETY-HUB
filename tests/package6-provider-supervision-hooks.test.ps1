$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\tools\package6-provider-supervision-hooks.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count -or $ast.EndBlock.Statements.Count -ne 2){throw 'HOOK_PARSE'}
foreach($definition in $ast.EndBlock.Statements){
  if($definition -isnot [Management.Automation.Language.FunctionDefinitionAst]){throw 'HOOK_TOP_LEVEL'}
  . ([scriptblock]::Create($definition.Extent.Text))
}
function Assert-True([bool]$value){if(-not $value){throw 'HOOK_ASSERT'}}
# All OS-facing commands are replaced before any helper invocation. No real
# process enumeration, wait, termination, ACL/root action or child is executed.
$script:rows=@([pscustomobject]@{ProcessId=124;ParentProcessId=123},[pscustomobject]@{ProcessId=125;ParentProcessId=124},[pscustomobject]@{ProcessId=999;ParentProcessId=1})
$script:failProbe=$false;$script:queries=0;$script:stopped=@();$script:alive=@{123=$true;124=$true;125=$true;999=$true}
function Get-CimInstance {param($ClassName,$Property,$OperationTimeoutSec,$ErrorAction)
  Assert-True ($ClassName -ceq 'Win32_Process');Assert-True ($OperationTimeoutSec -eq 5)
  Assert-True (($Property -join '|') -ceq 'ProcessId|ParentProcessId');Assert-True ($ErrorAction -ceq 'Stop')
  $script:queries++;if($script:failProbe){throw 'PRIVATE probe detail'};return $script:rows
}
function Get-Process {param([int]$Id,$ErrorAction)if($script:alive.ContainsKey($Id)){[pscustomobject]@{Id=$Id}}}
function Stop-Process {param([int]$Id,[switch]$Force,$ErrorAction)Assert-True $Force;$script:stopped+=$Id;$script:alive.Remove($Id)}
function Start-Sleep {throw 'NO_TEST_SLEEP_PERMITTED'}
$script:P6ProviderClock=[Diagnostics.Stopwatch]::StartNew()
$script:P6ProviderSupervisionStats=@{ProbeCount=0;ProbeTotalMs=0;ProbeMaxMs=0;ProbeFailures=0;PreStopObservations=@()}
$tracked=[System.Collections.Generic.HashSet[int]]::new();[void]$tracked.Add(123)
Update-TrackedDescendants $tracked
Assert-True ($tracked.Count -eq 3 -and $tracked.Contains(124) -and $tracked.Contains(125) -and -not $tracked.Contains(999))
Assert-True ($script:queries -eq 1 -and $script:P6ProviderSupervisionStats.ProbeCount -eq 1)
$cases=1
Stop-ExactTree 123 $tracked
Assert-True (($script:stopped -join '|') -ceq '125|124|123');Assert-True ($script:alive.ContainsKey(999))
Assert-True ($script:P6ProviderSupervisionStats.PreStopObservations.Count -eq 1)
Assert-True ($script:P6ProviderSupervisionStats.PreStopObservations[0].RootPresent -eq $true);$cases++
Stop-ExactTree 123 $tracked
Assert-True ($script:P6ProviderSupervisionStats.PreStopObservations[1].RootPresent -eq $false);$cases++
$script:failProbe=$true;$before=$script:stopped.Count;$denied=$false
try{Update-TrackedDescendants $tracked}catch{Assert-True ($_.Exception.Message -ceq 'P6_PROVIDER_TREE_PROBE_FAILED');$denied=$true}
Assert-True $denied;Assert-True ($script:P6ProviderSupervisionStats.ProbeFailures -eq 1 -and $script:stopped.Count -eq $before);$cases++
$commands=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
foreach($forbidden in @('Start-Process','Remove-Item','Invoke-WebRequest','New-Item','Set-Acl')){Assert-True ($forbidden -cnotin $commands)}
Assert-True ($ast.Extent.Text.Contains('PreStopObservations.Count -lt 8'));$cases++
Write-Output ('P6_PROVIDER_SUPERVISION_HOOKS_OFFLINE_PASS|CASES='+$cases+'|MOCKED_OS_COMMANDS_ONLY')
