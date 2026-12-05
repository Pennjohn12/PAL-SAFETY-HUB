# Offline check of the prepared invocation against the existing path guard.
# Extract only the two pure/injected functions. Never execute/dot-source the
# supervisor, its native metadata provider, SDK or process/IO orchestration.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$runner=Join-Path $repo 'tools/package8-connected-authoring-r03-run.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($runner,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'PARSE_FAILED'}
foreach($name in @('Assert-P8PathComponent','Assert-P8LocalHydratedPath')){
  $matches=@($ast.FindAll({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq $name},$true))
  if($matches.Count -ne 1){throw 'FUNCTION_IDENTITY'}
  . ([scriptblock]::Create($matches[0].Extent.Text))
}
$spec=Get-Content -Raw -LiteralPath (Join-Path $repo 'tools/package8-connected-authoring-r03-preparation.json')|ConvertFrom-Json
$command=$spec.invocationCorrection.command
$commandAst=[Management.Automation.Language.Parser]::ParseInput($command,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'COMMAND_PARSE'}
$calls=@($commandAst.FindAll({param($a)$a -is [Management.Automation.Language.CommandAst]},$true))
if($calls.Count -ne 1){throw 'COMMAND_COUNT'}
$parts=$calls[0].CommandElements;$planArgument=$null
for($i=0;$i -lt $parts.Count;$i++){
  if($parts[$i] -is [Management.Automation.Language.CommandParameterAst] -and $parts[$i].ParameterName -ceq 'PlanFile'){
    if($null -ne $planArgument -or $parts[$i+1] -isnot [Management.Automation.Language.StringConstantExpressionAst]){throw 'PLAN_ARGUMENT'}
    $planArgument=$parts[$i+1].Value
  }
}
$script:metadataReads=0
$fake={param($p)$script:metadataReads++;[pscustomobject]@{Canonical=[IO.Path]::GetFullPath($p);Attributes=0;Tag=0}}
$expected=Join-Path $repo 'tools/package8-connected-authoring-r03-plan.json'
if((Assert-P8LocalHydratedPath $planArgument $fake) -cne $expected -or $script:metadataReads -lt 2){throw 'ABSOLUTE_PLAN_FAILED'}
$before=$script:metadataReads;$denied=$false
try{Assert-P8LocalHydratedPath 'tools/package8-connected-authoring-r03-plan.json' $fake}catch{if($_.Exception.Message -ceq 'P8_PATH_FORM'){$denied=$true}else{throw}}
if(-not $denied -or $script:metadataReads -ne $before){throw 'RELATIVE_PLAN_NOT_DENIED_BEFORE_IO'}
Write-Output 'PASS|2 invocation-path checks|injected metadata only|supervisor not invoked'
