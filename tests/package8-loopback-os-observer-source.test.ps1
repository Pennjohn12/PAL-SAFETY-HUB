# AST-only. Never evaluate/import/dot-source OS observer or service definitions.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $PSScriptRoot '../tools/package8-loopback-os-observer-source.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'OBSERVER_PARSE'}
$definitions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$false))
if($definitions.Count -ne 3){throw 'OBSERVER_DEFINITIONS'}
$commands=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
foreach($command in $commands){if($command -cnotin @('Get-NetTCPConnection','Where-Object','Get-Process','Read-PalLoopbackListenerSnapshot')){throw 'OBSERVER_COMMAND_SCOPE'}}
$running=@($definitions|Where-Object{$_.Name -ceq 'Read-PalLoopbackRunningSnapshot'})[0].Extent.Text
if(($running.Split('$process.Refresh()').Count-1) -ne 2 -or -not $running.Contains('$process.MainModule.FileName')){throw 'OBSERVER_IDENTITY_SOURCE'}
Write-Output 'LOOPBACK_OS_OBSERVER_AST_ONLY_PASS|NOT_INVOKED'
