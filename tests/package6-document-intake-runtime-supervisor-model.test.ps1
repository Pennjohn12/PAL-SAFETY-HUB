# SOURCE/MODEL TEST ONLY. Parse the prepared supervisor; evaluate only three
# pure policy functions against injected observations. No native type, process,
# network observation, permission, directory or file mutation is invoked.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$file=Join-Path $PSScriptRoot '../tools/package6-document-intake-runtime-local-run-r01.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SUPERVISOR_PARSE'}
$names=@('Assert-P6KernelImageIdentity','Assert-P6OwnedListenerSet','Assert-P6StoppedListenerSet')
foreach($name in $names){
  $matches=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true))
  if($matches.Count -ne 1){throw 'PURE_POLICY_COUNT'}
  . ([scriptblock]::Create($matches[0].Extent.Text))
}
function Expect-Denied([scriptblock]$Action,[string]$Expected){
  $caught=$false
  try{& $Action|Out-Null}catch{if($_.Exception.Message -cne $Expected){throw};$caught=$true}
  if(-not $caught){throw ('EXPECTED_DENIAL_'+$Expected)}
}
function Same($Actual,$Expected){if($Actual -cne $Expected){throw 'MODEL_ASSERTION'}}
$java='C:\owned\java.exe';$node='C:\owned\node.exe';$console='C:\Windows\System32\conhost.exe'
$identity=@{Role='FIRESTORE_JAVA';LiveKernelBinding=$true;Observation=@{
  ProcessId=102;InExactJob=$true;KernelError=$null;CreationFileTimeUtc=200;KernelImage=$java}}
$rows=@(8095,8096,9152,45001)|ForEach-Object{[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=[int]$_;OwningProcess=102}}
$r=Assert-P6OwnedListenerSet $rows @(101,102) 101 $identity $java 0 $false
Same $r.port 45001
Same $r.nodeClientAccess $false
$http=[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=8099;OwningProcess=101}
Expect-Denied {Assert-P6OwnedListenerSet ($rows+@($http)) @(101,102) 101 $identity $java 0 $false} 'EARLY_HTTP_LISTENER'
Write-Output 'ok 1 - backend admission requires exactly the three owned endpoints plus one pinned internal listener'

$r=Assert-P6OwnedListenerSet ($rows+@($http)) @(101,102,103) 101 $identity $java 45001 $true
Same $r.ownerProcessId 102
$wrong=[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=8099;OwningProcess=103}
Expect-Denied {Assert-P6OwnedListenerSet ($rows+@($wrong)) @(101,102,103) 101 $identity $java 45001 $true} 'UNAPPROVED_LISTENER_OWNER'
$conflict=[pscustomobject]@{LocalAddress='::';LocalPort=8099;OwningProcess=999}
Expect-Denied {Assert-P6OwnedListenerSet ($rows+@($http,$conflict)) @(101,102,103) 101 $identity $java 45001 $true} 'FIXED_LISTENER_OWNERSHIP'
Expect-Denied {Assert-P6OwnedListenerSet ($rows+@($http)) @(101,102,103) 101 $identity $java 45002 $true} 'INTERNAL_LISTENER_CHANGED'
$identity.LiveKernelBinding=$false
Expect-Denied {Assert-P6OwnedListenerSet ($rows+@($http)) @(101,102,103) 101 $identity $java 45001 $true} 'FIRESTORE_LISTENER_KERNEL_IDENTITY'
$identity.LiveKernelBinding=$true
Write-Output 'ok 2 - client admission rejects another HTTP owner wildcard conflict changed internal port or unproved kernel binding'

$roles=[Collections.Generic.HashSet[string]]::new();$parents=[Collections.Generic.HashSet[string]]::new()
$parent=@{Role='HOST_NODE';LiveKernelBinding=$true;Observation=@{ProcessId=101;KernelError=$null;InExactJob=$true;CreationFileTimeUtc=100}}
$child=@{ProcessId=103;KernelParentProcessId=101;KernelImage=$node;CreationFileTimeUtc=300;InExactJob=$true;KernelError=$null}
$r=Assert-P6KernelImageIdentity $child $node $java $console 101 $parent $roles $parents 'client'
Same $r.Role 'CLIENT_NODE'
Expect-Denied {Assert-P6KernelImageIdentity $child $node $java $console 101 $parent $roles $parents 'matrix'} 'UNEXPECTED_KERNEL_JOB_EXECUTABLE'
$parent.Role='CLIENT_NODE'
Expect-Denied {Assert-P6KernelImageIdentity $child $node $java $console 101 $parent $roles $parents 'client'} 'UNEXPECTED_KERNEL_JOB_EXECUTABLE'
$parent.Role='HOST_NODE';$child.KernelParentProcessId=999
Expect-Denied {Assert-P6KernelImageIdentity $child $node $java $console 101 $parent $roles $parents 'client'} 'KERNEL_PARENT_BINDING'
$child.KernelParentProcessId=101;$child.KernelImage='C:\foreign\node.exe'
Expect-Denied {Assert-P6KernelImageIdentity $child $node $java $console 101 $parent $roles $parents 'client'} 'UNEXPECTED_KERNEL_JOB_EXECUTABLE'
Write-Output 'ok 3 - exact host child image parent and launch label required; former matrix grandchild authority removed'

Assert-P6StoppedListenerSet @() @(101,102,103) 45001
Expect-Denied {Assert-P6StoppedListenerSet @($http) @(101,102,103) 45001} 'STOPPED_LISTENER_REMAINS'
$left=[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=45001;OwningProcess=999}
Expect-Denied {Assert-P6StoppedListenerSet @($left) @(101,102,103) 45001} 'STOPPED_LISTENER_REMAINS'
Write-Output 'ok 4 - shutdown rejects captured PID fixed-port or internal-port residue'
$substitution=@($rows|Where-Object{$_.LocalPort -ne 45001})+@($http)
Expect-Denied {Assert-P6OwnedListenerSet $substitution @(101,102) 101 $identity $java 0 $false} 'EARLY_HTTP_LISTENER'
Write-Output 'ok 5 - early HTTP cannot substitute for the missing Java internal listener at the pre-seed gate'
Write-Output 'P6_INTAKE_SUPERVISOR_MODEL_PASS|5|NO_NATIVE_EXECUTION'

