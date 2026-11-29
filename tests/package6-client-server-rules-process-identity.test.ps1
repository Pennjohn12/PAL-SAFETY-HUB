# Extract and test only source/model definitions. Never invoke supervisor entry.
param([switch]$CompileDefinitions)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path $PSScriptRoot -Parent
$file=Join-Path $repo 'tools/package6-client-server-rules-local-run-r03.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SUPERVISOR_PARSE'}
$functions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-P6KernelImageIdentity'},$true))
if($functions.Count -ne 1){throw 'MODEL_DEFINITION'}
. ([scriptblock]::Create($functions[0].Extent.Text))
$node='C:\exact\node.exe';$java='C:\exact\java.exe';$script:checks=0
function Expect-Denied($Observation,[string]$Reason){
  $denied=$false
  try{$null=Assert-P6KernelImageIdentity $Observation $node $java}catch{if($_.Exception.Message -notlike "*$Reason*"){throw};$denied=$true}
  if(-not $denied){throw 'MODEL_EXPECTED_DENIAL'};$script:checks++
}
foreach($image in @($node,$java,('\\?\'+$node))){
  $observation=@{KernelImage=$image;InExactJob=$true;CreationFileTimeUtc=123456789;KernelError=$null}
  $result=Assert-P6KernelImageIdentity $observation $node $java
  if($result -ine $node -and $result -ine $java){throw 'MODEL_VALID_IMAGE'};$script:checks++
}
foreach($image in @($null,'C:\Windows\System32\conhost.exe','C:\unapproved\node.exe','C:\exact\node.exe.extra')){
  Expect-Denied @{KernelImage=$image;InExactJob=$true;CreationFileTimeUtc=123456789;KernelError=$null} 'UNEXPECTED_KERNEL_JOB_EXECUTABLE'
}
Expect-Denied @{KernelImage=$node;InExactJob=$false;CreationFileTimeUtc=123456789;KernelError=$null} 'IDENTITY_UNCERTAIN'
Expect-Denied @{KernelImage=$node;InExactJob=$true;CreationFileTimeUtc=0;KernelError=$null} 'IDENTITY_UNCERTAIN'
Expect-Denied @{KernelImage=$node;InExactJob=$true;CreationFileTimeUtc=123456789;KernelError='QUERY_IMAGE_5'} 'IDENTITY_UNCERTAIN'
$source=[IO.File]::ReadAllText($file)
if($source.IndexOf("Status='OBSERVED_NOT_YET_VALIDATED'") -ge $source.IndexOf('$image=Assert-P6KernelImageIdentity')){throw 'OBSERVATION_MUST_PRECEDE_CLASSIFICATION'};$script:checks++
if($source.IndexOf('if(!IsProcessInJob(Handle,job,out member))') -ge $source.IndexOf('if(!QueryFullProcessImageNameW(Handle')){throw 'MEMBERSHIP_MUST_PRECEDE_IMAGE_QUERY'};$script:checks++
if($source -match 'if\(\$row\.ExecutablePath' -or $source -notmatch 'finally\{\$identity.Dispose\(\)\}'){throw 'KERNEL_HANDLE_REQUIRED'};$script:checks++
foreach($pair in @(
  @('tools/package6-client-server-rules-local-run.ps1','a32a8a8d38ec133a906174e6a0cf24daf3984b811c8a99443040a50a1f85547a'),
  @('tools/package6-client-server-rules-local-run-r02.ps1','4af381380aa4580ae07cd94d103b0312d571f17d0e7863d663bb955fe2fcf32b'),
  @('tools/package6-client-server-rules-local-host.mjs','013594a658808799319415e484ee9bcc071fd243c7ee373106941d3bab23dc94'),
  @('tools/package6-client-server-rules-local-host-source.mjs','b8c684e3b067ca85915fcfa1b6e7fde5b82b4f524e98e8ef3248b79be78a5ff9'))){
  if((Get-FileHash -LiteralPath (Join-Path $repo $pair[0])).Hash.ToLowerInvariant() -cne $pair[1]){throw 'CONSUMED_SOURCE_CHANGED'};$script:checks++
}
if($CompileDefinitions){
  # C# compilation only. No constructor or native function is called.
  $definitions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.StringConstantExpressionAst] -and
    $n.Value.Contains('public sealed class P6RulesJob')},$true))
  if($definitions.Count -ne 1){throw 'NATIVE_SOURCE_DEFINITION'}
  Add-Type -TypeDefinition $definitions[0].Value
  $script:checks++
}
Write-Output "P6_PROCESS_IDENTITY_SOURCE_MODEL_PASS|$script:checks|NO_PROCESS_START_NO_JOB_ASSIGNMENT_NO_ENGINES"
