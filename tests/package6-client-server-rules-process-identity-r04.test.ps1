# Source/model and optional compilation checks only. No supervisor/native calls.
param([switch]$CompileDefinitions)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path $PSScriptRoot -Parent;$file=Join-Path $repo 'tools/package6-client-server-rules-local-run-r04.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SUPERVISOR_PARSE'}
$defs=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-P6KernelImageIdentity'},$true))
if($defs.Count -ne 1){throw 'IDENTITY_MODEL_SOURCE'};. ([scriptblock]::Create($defs[0].Extent.Text))
$node='C:\exact\node.exe';$java='C:\exact\java.exe';$console='C:\Windows\System32\conhost.exe';$script:checks=0
function Observation([int]$Id,[int]$ParentId,[string]$Image,[long]$Time=100000000){
  return @{ProcessId=$Id;KernelParentProcessId=$ParentId;KernelImage=$Image;CreationFileTimeUtc=$Time;InExactJob=$true;KernelError=$null}
}
function Parent($Observation,[string]$Role){return @{Observation=$Observation;Role=$Role;LiveKernelBinding=$true}}
function Classify($Observation,$Parent,$Roles,$Helpers,[string]$Label=''){
  return Assert-P6KernelImageIdentity $Observation $node $java $console 10 $Parent $Roles $Helpers $Label
}
function Expect-Denial([scriptblock]$Work,[string]$Reason){
  $failed=$false;try{& $Work|Out-Null}catch{if($_.Exception.Message -notlike "*$Reason*"){throw};$failed=$true}
  if(-not $failed){throw "EXPECTED_DENIAL_$Reason"};$script:checks++
}
$roles=[Collections.Generic.HashSet[string]]::new();$helpers=[Collections.Generic.HashSet[string]]::new()
$hostObservation=Observation 10 1 $node;$hostParent=Parent $hostObservation 'HOST_NODE'
$c=Classify $hostObservation $null $roles $helpers
if($c.Role -cne 'HOST_NODE'){throw 'HOST_ROLE'};$null=$roles.Add($c.Role);$script:checks++
$runtime=@($hostParent)
foreach($item in @(@(20,$java,'firestore','FIRESTORE_JAVA'),@(30,$java,'storage-rules','STORAGE_JAVA'),@(40,$node,'matrix','MATRIX_NODE'))){
  $o=Observation $item[0] 10 $item[1] 110000000;$c=Classify $o $hostParent $roles $helpers $item[2]
  if($c.Role -cne $item[3]){throw 'RUNTIME_ROLE'};$null=$roles.Add($c.Role);$runtime+=Parent $o $c.Role;$script:checks++
}
$matrixParent=$runtime[-1];$testObservation=Observation 50 40 $node 120000000
$c=Classify $testObservation $matrixParent $roles $helpers
if($c.Role -cne 'TEST_NODE'){throw 'TEST_WORKER_ROLE'};$null=$roles.Add($c.Role);$runtime+=Parent $testObservation $c.Role;$script:checks++
foreach($parent in $runtime){
  $o=Observation ($parent.Observation.ProcessId+100) $parent.Observation.ProcessId $console ($parent.Observation.CreationFileTimeUtc+200000)
  $c=Classify $o $parent $roles $helpers
  if($c.Role -cne 'CONSOLE_HELPER'){throw 'HELPER_ROLE'};$null=$helpers.Add($c.ParentKey);$script:checks++
  Expect-Denial {Classify $o $parent $roles $helpers} 'CONSOLE_PARENT_CREATION_BINDING'
}
if($helpers.Count -ne 5){throw 'HELPER_BOUND'};$script:checks++
$emptyRoles=[Collections.Generic.HashSet[string]]::new();$emptyHelpers=[Collections.Generic.HashSet[string]]::new()
$helper=Observation 110 10 $console 100200000
$badParent=Parent $hostObservation 'HOST_NODE';$badParent.LiveKernelBinding=$false
Expect-Denial {Classify $helper $badParent $roles $emptyHelpers} 'KERNEL_PARENT_BINDING'
Expect-Denial {Classify $helper $null $roles $emptyHelpers} 'KERNEL_PARENT_BINDING'
$helperParent=Parent (Observation 99 10 $console) 'CONSOLE_HELPER'
Expect-Denial {Classify (Observation 110 99 $console 100200000) $helperParent $roles $emptyHelpers} 'CONSOLE_PARENT_CREATION_BINDING'
Expect-Denial {Classify (Observation 110 10 $console 120000001) $hostParent $roles $emptyHelpers} 'CONSOLE_PARENT_CREATION_BINDING'
Expect-Denial {Classify (Observation 110 10 $console 99999999) $hostParent $roles $emptyHelpers} 'KERNEL_PARENT_BINDING'
Expect-Denial {Classify (Observation 110 99 $console) $hostParent $roles $emptyHelpers} 'KERNEL_PARENT_BINDING'
Expect-Denial {Classify (Observation 110 10 'C:\unapproved\conhost.exe') $hostParent $roles $emptyHelpers} 'UNEXPECTED_KERNEL'
Expect-Denial {Classify (Observation 60 10 $node) $hostParent $emptyRoles $emptyHelpers} 'UNEXPECTED_KERNEL'
Expect-Denial {Classify (Observation 60 10 $java) $hostParent $emptyRoles $emptyHelpers} 'UNEXPECTED_KERNEL'
Expect-Denial {Classify (Observation 60 99 $java) $helperParent $emptyRoles $emptyHelpers 'firestore'} 'UNEXPECTED_KERNEL'
Expect-Denial {Classify (Observation 60 10 $node) $hostParent $roles $emptyHelpers 'matrix'} 'UNEXPECTED_KERNEL'
$errorObservation=Observation 110 10 $console;$errorObservation.KernelError='QUERY_PARENT_NTSTATUS_5'
Expect-Denial {Classify $errorObservation $hostParent $roles $emptyHelpers} 'IDENTITY_UNCERTAIN'
$source=[IO.File]::ReadAllText($file)
foreach($required in @('if(!IsProcessInJob(Handle,job,out member))','NtQueryInformationProcess(Handle,0',
  '$parent.LiveKernelBinding=$job.StillOwns($parent.Identity)','CONSOLE_LISTENER_FORBIDDEN',
  '$launchLabel=Read-P6ExactLaunchRecord $processId $plan','CHILD_LAUNCH_ARGUMENTS',
  '$retainedIdentities.Add($identity)')){if(-not $source.Contains($required)){throw 'REQUIRED_SOURCE_GUARD'};$script:checks++}
if($source.IndexOf("Status='OBSERVED_NOT_YET_VALIDATED'") -ge $source.IndexOf('$classification=Assert-P6KernelImageIdentity')){throw 'LOG_ORDER'};$script:checks++
foreach($pair in @(
 @('tools/package6-client-server-rules-local-run-r03.ps1','1adabd382a1f0e904256b2f892f112c8302792ae3d63397385cf7e7d9461d57d'),
 @('tools/package6-client-server-rules-local-host-r03.mjs','80cefc1e7d0f3d4cf373bd943e89ef7f34e94b1e2be5c57173e658f7351881bd'),
 @('tools/package6-client-server-rules-local-host-source-r03.mjs','c41195da4577c36a5981c846f0c0f9b866ac17f3d0ed64a42591d3054fb35bf0'))){
 if((Get-FileHash -LiteralPath (Join-Path $repo $pair[0])).Hash.ToLowerInvariant() -cne $pair[1]){throw 'CONSUMED_SOURCE_CHANGED'};$script:checks++
}
if($CompileDefinitions){
 $native=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('public sealed class P6RulesJob')},$true))
 if($native.Count -ne 1){throw 'NATIVE_SOURCE'}
 Add-Type -TypeDefinition $native[0].Value # Compile only; no constructor or native method call.
 $script:checks++
}
Write-Output "P6_R04_IDENTITY_SOURCE_MODEL_PASS|$script:checks|NO_PROCESS_START_NO_NATIVE_QUERY_NO_ENGINES"
