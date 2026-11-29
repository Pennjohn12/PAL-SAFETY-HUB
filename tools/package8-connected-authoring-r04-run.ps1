# SOURCE PREPARATION ONLY. Invocation consumes one exact approval, including failure.
# No preparation/probe switch. Fresh isolated local backend only; no Storage, cloud, inherited credentials or deletion.
param([switch]$ApprovedConnectedAuthoring,
  [string]$Executor='', [string]$ExpectedSourceHash='', [string]$PlanFile='', [string]$PlanSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedConnectedAuthoring -or $Executor -cne 'Duke' -or
  $ExpectedSourceHash -cnotmatch '\A[a-f0-9]{64}\z' -or $PlanSha256 -cnotmatch '\A[a-f0-9]{64}\z'){
  Write-Output 'P8_LOCAL_STOP|EXACT_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-connected-authoring-r04'
$node='C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$java='C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\jdk-21.0.12.1-verified\jdk-21.0.12.1+1\bin\java.exe'
$console='C:\Windows\System32\conhost.exe'
$pwsh='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$entry=Join-Path $repo 'tools\package8-connected-authoring-r04-host.mjs'
$clock=[Diagnostics.Stopwatch]::StartNew();$job=$null;$process=$null;$outTask=$null;$errTask=$null;$code=1;$stage='PREFLIGHT';$workspaceOwned=$false;$runtimeIdentities=@{};$retainedIdentities=[Collections.Generic.List[object]]::new();$latchedInternalPort=0;$listenersRechecked=$false;$seen=$null
$primaryOutcome='NOT_COMPLETED';$closureOutcome='NOT_STARTED';$forcedStop=$false;$primaryError=$null;$closureError=$null
# Read-only metadata validation definitions; never dot-source this executable supervisor.
# CLOUD tags are allowed only within this exact OneDrive tree, never cache/Temp/runtime.
function Get-P8PathMetadata([string]$Path) {
  if(-not ('P8CloudPathMetadata' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class P8ConnectedEvidence {
 public static long MetadataBytes;
 static byte[] Bytes(string value){return new System.Text.UTF8Encoding(false).GetBytes(value);}
 public static void WriteNew(string name,string value,bool plan){
  byte[] bytes=Bytes(value);
  if(plan){if(bytes.Length>2097152)throw new Exception("APPROVED_PLAN_CAP");}
  else {if(MetadataBytes+bytes.Length>524288)throw new Exception("SUPERVISOR_METADATA_CAP");MetadataBytes+=bytes.Length;}
  using(var stream=new System.IO.FileStream(name,System.IO.FileMode.CreateNew,System.IO.FileAccess.Write,System.IO.FileShare.Read)){
   stream.Write(bytes,0,bytes.Length);stream.Flush(true);
  }
 }
 public static void AppendAllText(string name,string value){
  byte[] bytes=Bytes(value);if(MetadataBytes+bytes.Length>520192)throw new Exception("SUPERVISOR_METADATA_CAP");
  MetadataBytes+=bytes.Length;
  using(var stream=new System.IO.FileStream(name,System.IO.FileMode.Append,System.IO.FileAccess.Write,System.IO.FileShare.Read)){
   stream.Write(bytes,0,bytes.Length);stream.Flush(true);
  }
 }
}
public sealed class P8CloudPathMetadata {
 public uint Attributes;public uint Tag;public string Canonical;
 [StructLayout(LayoutKind.Sequential)] struct AttributeTag {public uint Attributes;public uint Tag;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int info,out AttributeTag data,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder name,uint size,uint flags);
 public static P8CloudPathMetadata Read(string path) {
  // READ_ATTRIBUTES only; OPEN_REPARSE_POINT + BACKUP_SEMANTICS + OPEN_NO_RECALL.
  // No file-content read, hydration request, write or reparse traversal at leaf.
  using(var handle=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02300000,IntPtr.Zero)) {
   if(handle.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());
   AttributeTag data;if(!GetFileInformationByHandleEx(handle,9,out data,8))throw new Win32Exception(Marshal.GetLastWin32Error());
   var name=new StringBuilder(32768);uint count=GetFinalPathNameByHandleW(handle,name,(uint)name.Capacity,0);
   if(count==0)throw new Win32Exception(Marshal.GetLastWin32Error());if(count>=name.Capacity)throw new Exception("P8_PATH_CANONICAL_CAP");
   return new P8CloudPathMetadata{Attributes=data.Attributes,Tag=data.Tag,Canonical=name.ToString()};
  }
 }
}
'@
  }
  return [P8CloudPathMetadata]::Read($Path)
}
function Assert-P8PathComponent([string]$Path,$Metadata,[bool]$AllowCloud) {
  $expected=[IO.Path]::GetFullPath($Path)
  $canonical=[string]$Metadata.Canonical
  if($canonical.StartsWith('\\?\')){$canonical=$canonical.Substring(4)}
  if(-not [string]::Equals($expected,$canonical,[StringComparison]::OrdinalIgnoreCase)){throw 'P8_PATH_CANONICAL_MISMATCH'}
  $attrs=[uint32]$Metadata.Attributes;$tag=[uint32]$Metadata.Tag
  # OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: no network hydration permitted.
  if(($attrs -band 0x00441000) -ne 0){throw 'P8_PATH_NOT_HYDRATED'}
  if(($attrs -band 0x400) -ne 0){
    $cloudBase=[uint32]2415919130 # 0x9000001a, Microsoft non-name-surrogate CLOUD.
    $cloudMask=[uint32]4294905855 # 0xffff0fff; only documented CLOUD_1..CLOUD_F variant bits.
    if(-not $AllowCloud -or ($tag -band $cloudMask) -ne $cloudBase){throw 'P8_PATH_REPARSE_DENIED'}
  } elseif($tag -ne 0){throw 'P8_PATH_TAG_WITHOUT_REPARSE'}
}
function Assert-P8LocalHydratedPath([string]$Path,[scriptblock]$ReadMetadata={param($p)Get-P8PathMetadata $p}) {
  if(-not [IO.Path]::IsPathFullyQualified($Path) -or $Path -match '^\\\\' -or $Path -match '^[^:]+:.*:'){throw 'P8_PATH_FORM'}
  $full=[IO.Path]::GetFullPath($Path)
  $oneDrive='C:\Users\JVPAN\OneDrive'
  $inTree=[string]::Equals($full,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase)
  # Walk top-down. Never open a child until every parent is proved nonredirecting.
  $parts=[Collections.Generic.List[string]]::new();$cursor=$full
  while($cursor){$parts.Add($cursor);$parent=[IO.Path]::GetDirectoryName($cursor);if($parent -ceq $cursor){break};$cursor=$parent}
  for($index=$parts.Count-1;$index -ge 0;$index--){
    $component=$parts[$index]
    $cloud=$inTree -and ([string]::Equals($component,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $component.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase))
    Assert-P8PathComponent $component (& $ReadMetadata $component) $cloud
  }
  return $full
}

function Require-PlainPath([string]$name){return Assert-P8LocalHydratedPath $name}
function Require-Pin([string]$name,[long]$bytes,[string]$hash){
  if($clock.ElapsedMilliseconds -ge 210000){throw 'SUPERVISOR_WORK_TIMEOUT'}
  $full=Require-PlainPath $name;$item=Get-Item -LiteralPath $full -Force
  if($item.PSIsContainer -or $item.Length -ne $bytes -or (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'PIN_MISMATCH'}
}
function Write-NewText([string]$name,[string]$value){
  $full=[IO.Path]::GetFullPath($name)
  if(-not $full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'EVIDENCE_PATH'}
  [P8ConnectedEvidence]::WriteNew($full,$value,($full -ceq (Join-Path $root 'approved-plan.json')))
}
function Get-P8RemainingBudget([long]$Elapsed,[long]$Maximum,[long]$Deadline=240000){
  if($Elapsed -lt 0 -or $Maximum -lt 1 -or $Deadline -gt 240000 -or $Deadline -lt 1){throw 'CLOCK_ARGUMENTS'}
  $left=$Deadline-$Elapsed;if($left -le 0){throw 'SUPERVISOR_TIMEOUT'}
  return [int][Math]::Min($Maximum,$left)
}
function Assert-P8EvidenceBudget {
  # Inspect only this newly owned root. Never traverse a redirected directory.
  $pending=[Collections.Generic.Stack[string]]::new();$pending.Push($root);[long]$total=0;[int]$entries=0
  while($pending.Count){
    if($clock.ElapsedMilliseconds -ge 240000){throw 'SUPERVISOR_TIMEOUT'}
    foreach($entry in Get-ChildItem -LiteralPath $pending.Pop() -Force){
      $entries++;if($entries -gt 512 -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'EVIDENCE_TREE'}
      if($entry.PSIsContainer){$pending.Push($entry.FullName)}else{$total+=$entry.Length;if($total -gt 16777216){throw 'EVIDENCE_TOTAL_CAP'}}
    }
  }
  return $total
}
function Assert-P8KernelImageIdentity($Observation,[string]$Node,[string]$Java,[string]$Console,[int]$HostId,$Parent,$Roles,$ConsoleParents,[string]$LaunchLabel){
  if($Observation.KernelError -or -not $Observation.InExactJob -or $Observation.CreationFileTimeUtc -le 0){throw 'KERNEL_PROCESS_IDENTITY_UNCERTAIN'}
  $image=[string]$Observation.KernelImage
  if($image.StartsWith('\\?\')){$image=$image.Substring(4)}
  if($Observation.ProcessId -eq $HostId){
    if($image -ine $Node -or $Roles.Contains('HOST_NODE')){throw 'HOST_IDENTITY'}
    return @{Image=$image;Role='HOST_NODE';ParentKey=$null}
  }
  if($null -eq $Parent -or -not $Parent.LiveKernelBinding -or $Parent.Observation.KernelError -or
    -not $Parent.Observation.InExactJob -or $Observation.KernelParentProcessId -ne $Parent.Observation.ProcessId -or
    $Observation.CreationFileTimeUtc -lt $Parent.Observation.CreationFileTimeUtc){throw 'KERNEL_PARENT_BINDING'}
  $parentKey=[string]$Parent.Observation.ProcessId+':'+[string]$Parent.Observation.CreationFileTimeUtc
  if($image -ieq $Console){
    if($ConsoleParents.Count -ge 2 -or $ConsoleParents.Contains($parentKey) -or
      $Parent.Role -cnotin @('HOST_NODE','FIRESTORE_JAVA') -or
      ($Observation.CreationFileTimeUtc-$Parent.Observation.CreationFileTimeUtc) -gt 20000000){throw 'CONSOLE_PARENT_CREATION_BINDING'}
    return @{Image=$image;Role='CONSOLE_HELPER';ParentKey=$parentKey}
  }
  $role=$null
  if($Parent.Role -ceq 'HOST_NODE'){
    if($image -ieq $Java -and $LaunchLabel -ceq 'firestore'){$role='FIRESTORE_JAVA'}
  }
  if($null -eq $role -or $Roles.Contains($role)){throw 'UNEXPECTED_KERNEL_JOB_EXECUTABLE'}
  return @{Image=$image;Role=$role;ParentKey=$parentKey}
}
function Read-P8ExactLaunchRecord([int]$ChildId,$Plan){
  $journal=Join-Path $Plan.root 'children.jsonl';$until=[DateTime]::UtcNow.AddSeconds(2)
  do{
    if(Test-Path -LiteralPath $journal){
      if((Get-Item -LiteralPath $journal).Length -gt 65536){throw 'CHILD_JOURNAL_CAP'}
      $text=[IO.File]::ReadAllText($journal);$lines=$text.Split("`n")
      for($i=0;$i -lt $lines.Length-1;$i++){
        $row=$lines[$i]|ConvertFrom-Json
        if($row.pid -ne $ChildId){continue}
        $binary=$Plan.java
        switch -CaseSensitive ($row.label){
          'firestore' {$argsExpected=@($binary,'-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',$Plan.firestoreJar,'--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152','--project_id',$Plan.project,'--single_project_mode','true','--rules',($Plan.root+'/candidate/firestore.p8.rules'))}
          default {throw 'CHILD_LAUNCH_LABEL'}
        }
        if($row.spawnfile -cne $binary -or ($row.spawnargs|ConvertTo-Json -Compress) -cne ($argsExpected|ConvertTo-Json -Compress)){throw 'CHILD_LAUNCH_ARGUMENTS'}
        return [string]$row.label
      }
    }
    Start-Sleep -Milliseconds 20
  }while([DateTime]::UtcNow -lt $until)
  throw 'CHILD_LAUNCH_RECEIPT_MISSING'
}
function Assert-P8OwnedListenerSet($Listeners,[int[]]$OwnedIds,[int]$HostId,$FirestoreIdentity,[string]$JavaPath,[int]$ExpectedInternalPort=0){
  if($null -eq $Listeners -or $ExpectedInternalPort -lt 0 -or $ExpectedInternalPort -gt 65535){throw 'LISTENER_MODEL'}
  foreach($row in $Listeners){
    if($null -eq $row){throw 'LISTENER_MODEL'}
    foreach($key in @('LocalAddress','LocalPort','OwningProcess')){if($null -eq $row.PSObject.Properties[$key]){throw 'LISTENER_MODEL'}}
    if(($row.LocalPort -isnot [int] -and $row.LocalPort -isnot [uint16] -and $row.LocalPort -isnot [uint32]) -or
      ($row.OwningProcess -isnot [int] -and $row.OwningProcess -isnot [uint32] -and $row.OwningProcess -isnot [long]) -or
      $row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.OwningProcess -le 0 -or $row.LocalAddress -isnot [string]){throw 'LISTENER_MODEL'}
  }
  if($null -eq $FirestoreIdentity -or $FirestoreIdentity.Role -cne 'FIRESTORE_JAVA' -or
    -not $FirestoreIdentity.LiveKernelBinding -or -not $FirestoreIdentity.Observation.InExactJob -or
    $FirestoreIdentity.Observation.KernelError -or $FirestoreIdentity.Observation.CreationFileTimeUtc -le 0 -or
    $FirestoreIdentity.Observation.KernelImage -ine $JavaPath){throw 'FIRESTORE_LISTENER_KERNEL_IDENTITY'}
  $firestoreId=[int]$FirestoreIdentity.Observation.ProcessId
  if($firestoreId -notin $OwnedIds -or $HostId -notin $OwnedIds){throw 'LISTENER_JOB_OWNERSHIP'}
   $fixed=@(8095,8096,9152);$owned=@($Listeners|Where-Object{$_.OwningProcess -in $OwnedIds})
  foreach($row in $owned){
    if($row.LocalAddress -cne '127.0.0.1' -or $row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.LocalPort -eq 4417){throw 'UNAPPROVED_LISTENER_ADDRESS'}
    $expectedId=$firestoreId
    if($row.OwningProcess -ne $expectedId){throw 'UNAPPROVED_LISTENER_OWNER'}
  }
  foreach($port in $fixed){
    $rows=@($Listeners|Where-Object{$_.LocalPort -eq $port})
    $expectedId=$firestoreId
    if($rows.Count -ne 1 -or $rows[0].LocalAddress -cne '127.0.0.1' -or $rows[0].OwningProcess -ne $expectedId){throw 'FIXED_LISTENER_OWNERSHIP'}
  }
  $internal=@($owned|Where-Object{$_.LocalPort -notin $fixed})
  if($internal.Count -ne 1 -or $owned.Count -ne ($fixed.Count+1)){throw 'INTERNAL_LISTENER_COUNT'}
  if($internal[0].OwningProcess -ne $firestoreId -or $internal[0].LocalPort -in @(8095,8096,9152)){throw 'INTERNAL_LISTENER_ROLE'}
  if(@($Listeners|Where-Object{$_.LocalPort -eq $internal[0].LocalPort}).Count -ne 1){throw 'INTERNAL_LISTENER_OWNER_CONFLICT'}
  if($ExpectedInternalPort -ne 0 -and $internal[0].LocalPort -ne $ExpectedInternalPort){throw 'INTERNAL_LISTENER_CHANGED'}
  return @{host='127.0.0.1';port=[int]$internal[0].LocalPort;ownerRole='FIRESTORE_JAVA';
    ownerProcessId=$firestoreId;ownerCreationFileTimeUtc=$FirestoreIdentity.Observation.CreationFileTimeUtc;
    sourceReason='PINNED_GRPC_SERVER_INTERNAL_PORT_ZERO';nodeClientAccess=$false}
}
function Assert-P8StoppedListenerSet($Listeners,[int[]]$OwnedIds,[int]$InternalPort){
  foreach($row in $Listeners){
    if($row.OwningProcess -in $OwnedIds -or $row.LocalPort -in @(8095,8096,9152) -or
      ($InternalPort -ne 0 -and $row.LocalPort -eq $InternalPort)){throw 'STOPPED_LISTENER_REMAINS'}
  }
}
function Assert-P8ConnectedResult($HostResult,$MatrixResult,$Snapshot,[string[]]$ExpectedPaths,[string]$SnapshotHash,[long]$SnapshotBytes,[long]$HostBudget){
  $version='9ff585eba63032d89a9200120ab3a878b2695de3462bbfbf146f718d85f9f3c8'
  $cases=@('new-create-ack-loss','fresh-own-recovery-and-view','locator-association-denials','wrong-actor-denial','expired-and-revoked-session-denials','disabled-activation-denial')
  if($HostResult.kind -cne 'CONNECTED_AUTHORING_R04' -or $HostResult.sourceVersion -cne $version -or
    $HostResult.primary -cne 'passed' -or $HostResult.accepted -isnot [bool] -or $HostResult.accepted -ne $true -or
    $HostResult.closure.ok -isnot [bool] -or $HostResult.closure.ok -ne $true -or
    $HostResult.closure.sdk -cne 'closed' -or $HostResult.closure.app -cne 'closed' -or $HostResult.closure.backend -cne 'closed' -or
    $HostResult.finalSnapshotRecords -ne 14 -or $HostResult.deleteCalls -ne 0 -or
    $HostResult.databasePersistence -ne $false -or $HostResult.processShutdownProven -ne $false -or
    $HostResult.elapsedMs -lt 0 -or $HostResult.elapsedMs -ge $HostBudget){throw 'HOST_RESULT_REJECTED'}
  if($MatrixResult.sourceVersion -cne $version -or $MatrixResult.records -ne 14 -or
    ($MatrixResult.cases -join '|') -cne ($cases -join '|') -or ($MatrixResult.caseResults.id -join '|') -cne ($cases -join '|') -or
    $MatrixResult.caseResults.Count -ne 6 -or @($MatrixResult.caseResults|Where-Object{$_.passed -isnot [bool] -or $_.passed -ne $true}).Count -ne 0 -or
    $MatrixResult.originalPreserved -ne $true -or $MatrixResult.freshServiceRecovery -ne $true -or
    $MatrixResult.realAuth -ne $false -or $MatrixResult.realBrowser -ne $false -or $MatrixResult.http -ne $false -or
    $MatrixResult.cleanup -ne $false -or $MatrixResult.databaseRulesCredit -ne $false -or
    $MatrixResult.qualification -cne 'CONNECTED_AUTHORING_LOCAL_FIRESTORE_SYNTHETIC_AUTH_NOT_BROWSER_HTTP_RULES'){throw 'MATRIX_RESULT_REJECTED'}
  $c=$MatrixResult.counts
  if($c.seedCreates -ne 11 -or $c.serviceCreates -ne 3 -or $c.callerOperations -ne 12 -or $c.transactions -ne 11 -or
    $c.transactionAttempts -lt 11 -or $c.transactionAttempts -gt 33 -or $c.lostAcknowledgements -ne 1 -or
    $c.scopeGuardDenials -ne 3 -or $c.collectionQueries -ne 0 -or $c.updates -ne 0 -or $c.deletes -ne 0){throw 'MATRIX_COUNTERS'}
  if(($MatrixResult.caseResults[2].denials.boundary -join '|') -cne 'SCOPE_GUARD_BEFORE_BACKEND|CURRENT_SERVICE_DENIAL|CURRENT_SERVICE_DENIAL|SCOPE_GUARD_BEFORE_BACKEND' -or
    ($MatrixResult.caseResults[3].denials.boundary -join '|') -cne 'SCOPE_GUARD_BEFORE_BACKEND' -or
    ($MatrixResult.caseResults[4].denials.boundary -join '|') -cne 'CURRENT_SERVICE_DENIAL|CURRENT_SERVICE_DENIAL'){throw 'DENIAL_EVIDENCE_CLASSIFICATION'}
  if($Snapshot.format -cne 'pal-p8-connected-authoring-final-owned-rows-v1' -or $Snapshot.sourceVersion -cne $version -or
    $Snapshot.owner -cne 'revision-6a1438c90b2d48c5a21f7dc49386e0b1' -or $Snapshot.records.Count -ne 14 -or $ExpectedPaths.Count -ne 14 -or
    ($Snapshot.records.path -join '|') -cne ($ExpectedPaths -join '|') -or ($MatrixResult.ownedPaths -join '|') -cne ($ExpectedPaths -join '|') -or
    $SnapshotBytes -gt 131072 -or $SnapshotBytes -lt 1 -or $MatrixResult.finalSnapshot.file -cne 'final-owned-records.json' -or
    $MatrixResult.finalSnapshot.bytes -ne $SnapshotBytes -or $MatrixResult.finalSnapshot.sha256 -cne $SnapshotHash -or
    $MatrixResult.finalSnapshot.records -ne 14){throw 'FINAL_SNAPSHOT_BINDING'}
}
try{
  $null=Require-PlainPath $PSCommandPath
  if($PSCommandPath -cne (Join-Path $repo 'tools\package8-connected-authoring-r04-run.ps1') -or
    (Get-FileHash -LiteralPath $PSCommandPath).Hash.ToLowerInvariant() -cne $ExpectedSourceHash){throw 'SUPERVISOR_PIN'}
  Require-Pin $pwsh 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  if([Environment]::ProcessPath -cne $pwsh){throw 'POWERSHELL_HOST'}
  Require-Pin $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-Pin $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
  Require-Pin $console 1003520 'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11'
  # Reuse the established same-JAR internal-port contract and its historical pass.
  Require-Pin (Join-Path $repo 'PAL_CONTROL/PACKAGE_8_10_DIRECT_JAVA_INTERNAL_PORT_LOCAL_2026_10_24.json') 6170 '9e4f30cda21737609a7c60cb54eb3bfa87022d3c6d776c1762eefe384bfec8d4'
  Require-Pin (Join-Path $repo 'PAL_CONTROL/PACKAGE_8_10_CANONICAL_FIELD_READ_DIRECT_PASS_2026_10_24.json') 4861 'ed319cf530ac2754baf3f4ee34d51dff0c2b83a6daecfad314d5117b892b9529'
  $PlanFile=Require-PlainPath $PlanFile
  if((Get-Item -LiteralPath $PlanFile).Length -gt 2097152 -or (Get-FileHash -LiteralPath $PlanFile).Hash.ToLowerInvariant() -cne $PlanSha256){throw 'PLAN_PIN'}
  $plan=[IO.File]::ReadAllText($PlanFile)|ConvertFrom-Json
  if($plan.executionAttempt -cne 'connected-authoring-r04' -or
    $plan.executionSupervisor -cne 'tools/package8-connected-authoring-r04-run.ps1' -or
    $plan.schemaVersion -ne 1 -or $plan.root -cne $root.Replace('\','/') -or
    $plan.node -cne $node.Replace('\','/') -or $plan.java -cne $java.Replace('\','/') -or
    $plan.project -cne 'demo-pal-package8-field-read-transactions' -or $plan.backend -cne 'FRESH_LOCAL_FIRESTORE_ONLY' -or
    $plan.version -cne '9ff585eba63032d89a9200120ab3a878b2695de3462bbfbf146f718d85f9f3c8' -or
    $plan.hostMs -ne 190000 -or $plan.supervisorMs -ne 240000 -or $plan.matrixMs -ne 130000 -or
    $plan.ports.firestore -ne 8095 -or $plan.ports.webchannel -ne 8096 -or
    $plan.ports.websocket -ne 9152 -or
    $plan.cleanup -cne 'NONE_RETAIN_ALL_EVIDENCE' -or
    $plan.fixture.records -ne 14 -or $plan.fixture.creates -ne 14 -or $plan.fixture.updates -ne 0 -or
    $plan.fixture.cases -ne 6 -or
    $plan.fixture.objects -ne 0 -or $plan.fixture.deletes -ne 0 -or
    $plan.files.Count -lt 20 -or $plan.files.Count -gt 20000){throw 'PLAN_SCOPE'}
  if($plan.owner -cne 'revision-6a1438c90b2d48c5a21f7dc49386e0b1' -or
    $plan.ownedPaths.Count -ne 14 -or @($plan.ownedPaths|Select-Object -Unique).Count -ne 14 -or
    $plan.cases.Count -ne 6 -or $plan.limits.automaticRetry -ne 0){throw 'OWNERSHIP_SCOPE'}
  if($plan.consoleHelper.path -cne $console.Replace('\','/') -or $plan.consoleHelper.maxProcesses -ne 2 -or
    $plan.consoleHelper.maxPerRuntimeRole -ne 1 -or
    ($plan.consoleHelper.parentRoles -join ',') -cne 'HOST_NODE,FIRESTORE_JAVA' -or
    $plan.consoleHelper.creationWindowMs -ne 2000 -or $plan.consoleHelper.listenerAuthority -ne $false){throw 'CONSOLE_SCOPE'}
  if($plan.internalFirestoreListener.count -ne 1 -or $plan.internalFirestoreListener.host -cne '127.0.0.1' -or
    $plan.internalFirestoreListener.ownerRole -cne 'FIRESTORE_JAVA' -or
    $plan.internalFirestoreListener.portAssignment -cne 'OS_ASSIGNED_BY_GRPC_SERVER' -or
    $plan.internalFirestoreListener.nodeClientAccess -ne $false -or
    $plan.internalFirestoreListener.requireKernelIdentity -ne $true){throw 'INTERNAL_LISTENER_SCOPE'}
  foreach($pin in $plan.files){
    Require-Pin $pin.path $pin.bytes $pin.sha256
  }
  foreach($required in @($entry,(Join-Path $repo 'tools\package8-connected-authoring-r04-scope.mjs'),
    $PSCommandPath,(Join-Path $repo 'tools\package8-connected-authoring-r04-plan.mjs'),
    (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json'),
    (Join-Path $repo 'tests\security-emulator\connected-authoring-r04-source-loader.mjs'),
    (Join-Path $repo 'tests\security-emulator\connected-authoring-r04-matrix.mjs'))){
    if(@($plan.files|Where-Object{$_.path -ceq $required.Replace('\','/')}).Count -ne 1){throw 'HOST_SOURCE_PIN_REQUIRED'}
  }
  if(Test-Path -LiteralPath $root){throw 'ROOT_OCCUPIED'}
  $null=Require-PlainPath (Split-Path $root -Parent)
  if((Get-P8RemainingBudget $clock.ElapsedMilliseconds 190000 210000) -lt 60000){throw 'INSUFFICIENT_WORK_BUDGET'}
  # Observe every local TCP listener, including IPv6/wildcard conflicts. No bind/probe.
  foreach($listener in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()){
    if($listener.Port -in @(8095,8096,9152)){throw 'PORT_OCCUPIED'}
  }
  $stage='FRESH_WORKSPACE'
  $null=New-Item -ItemType Directory -Path $root -ErrorAction Stop
  $workspaceOwned=$true
  $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
  $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User;$acl.SetOwner($owner)
  foreach($sid in @($owner,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
  }
  Set-Acl -LiteralPath $root -AclObject $acl
  $observedAcl=Get-Acl -LiteralPath $root
  if(-not $observedAcl.AreAccessRulesProtected -or $observedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner.Value){throw 'ROOT_OWNER_ACL'}
  $observedRules=@($observedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  $expectedSids=@($owner.Value,'S-1-5-18','S-1-5-32-544')
  if($observedRules.Count -ne 3){throw 'ROOT_ACL_COUNT'}
  foreach($rule in $observedRules){
    if($rule.IsInherited -or $rule.IdentityReference.Value -cnotin $expectedSids -or
      $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
      $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
      $rule.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or
      $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){throw 'ROOT_ACL_RULE'}
  }
  if(@($observedRules|ForEach-Object{$_.IdentityReference.Value}|Select-Object -Unique).Count -ne 3){throw 'ROOT_ACL_DUPLICATE'}
  Write-NewText (Join-Path $root 'RUN_STARTED') ('One invocation '+[DateTime]::UtcNow.ToString('o'))
  foreach($name in @('candidate','home','temp','appdata','localappdata')){$null=[IO.Directory]::CreateDirectory((Join-Path $root $name))}
  Write-NewText (Join-Path $root 'approved-plan.json') ([IO.File]::ReadAllText($PlanFile))
  # Windows Job membership is kernel-maintained, so descendants cannot escape
  # between PID sampling intervals. The host waits for GO until assignment succeeds.
  $stage='JOB_SETUP'
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
public sealed class P8OwnedProcessIdentity : IDisposable {
 [StructLayout(LayoutKind.Sequential)] struct BasicInformation {public IntPtr ExitStatus,PebBaseAddress,AffinityMask,BasePriority,UniqueProcessId,InheritedFromUniqueProcessId;}
 [DllImport("kernel32.dll",SetLastError=true)] static extern SafeProcessHandle OpenProcess(uint access,bool inherit,uint id);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(SafeProcessHandle process,IntPtr job,out bool result);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,System.Text.StringBuilder name,ref uint size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(SafeProcessHandle process,out long created,out long exited,out long kernel,out long user);
 [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(SafeProcessHandle process,int kind,out BasicInformation data,int size,out int returned);
 internal SafeProcessHandle Handle;
 public int ProcessId;public int ParentProcessId;public bool InJob;public string Image;public long CreationFileTimeUtc;public string Error;
 internal P8OwnedProcessIdentity(int id,IntPtr job) {
  ProcessId=id;Handle=OpenProcess(0x1400,false,checked((uint)id));
  if(Handle.IsInvalid){Error="OPEN_PROCESS_"+Marshal.GetLastWin32Error();return;}
  bool member;if(!IsProcessInJob(Handle,job,out member)){Error="JOB_MEMBERSHIP_"+Marshal.GetLastWin32Error();return;}
  InJob=member;if(!member){Error="NOT_IN_EXACT_JOB";return;}
  // Query image/time only after membership on this retained kernel handle.
  var image=new System.Text.StringBuilder(32768);uint size=(uint)image.Capacity;
  if(!QueryFullProcessImageNameW(Handle,0,image,ref size)){Error="QUERY_IMAGE_"+Marshal.GetLastWin32Error();return;}
  Image=image.ToString();long created,exited,kernel,user;
  if(!GetProcessTimes(Handle,out created,out exited,out kernel,out user)){Error="QUERY_TIMES_"+Marshal.GetLastWin32Error();return;}
  CreationFileTimeUtc=created;
  BasicInformation basic;int returned;int status=NtQueryInformationProcess(Handle,0,out basic,Marshal.SizeOf(typeof(BasicInformation)),out returned);
  if(status!=0){Error="QUERY_PARENT_NTSTATUS_"+status;return;}
  if(basic.UniqueProcessId.ToInt64()!=id){Error="KERNEL_PID_MISMATCH";return;}
  ParentProcessId=checked((int)basic.InheritedFromUniqueProcessId.ToInt64());
 }
 internal bool Validate(IntPtr job){bool member;long created,exited,kernel,user;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member&&GetProcessTimes(Handle,out created,out exited,out kernel,out user)&&created==CreationFileTimeUtc&&exited==0;}
 public void Dispose(){if(Handle!=null){Handle.Dispose();Handle=null;}}
}
public sealed class P8RulesJob : IDisposable {
 [StructLayout(LayoutKind.Sequential)] struct BasicLimits {public long PerProcess,PerJob;public uint Flags;public UIntPtr Min,Max;public uint Active;public UIntPtr Affinity;public uint Priority,Scheduling;}
 [StructLayout(LayoutKind.Sequential)] struct IoCounters {public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
 [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {public BasicLimits Basic;public IoCounters Io;public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
 [StructLayout(LayoutKind.Sequential)] struct Accounting {public long User,Kernel,PeriodUser,PeriodKernel;public uint Faults,Total,Active,Terminated;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attributes,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int type,IntPtr value,uint length);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,IntPtr value,uint length,IntPtr returned);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 IntPtr handle;
 public P8RulesJob(){handle=CreateJobObject(IntPtr.Zero,null);if(handle==IntPtr.Zero)throw new Exception("JOB_CREATE");
  var limits=new ExtendedLimits();limits.Basic.Flags=0x2000; // KILL_ON_JOB_CLOSE; no breakaway.
  int size=Marshal.SizeOf(limits);IntPtr p=Marshal.AllocHGlobal(size);try{Marshal.StructureToPtr(limits,p,false);if(!SetInformationJobObject(handle,9,p,(uint)size))throw new Exception("JOB_LIMIT");}finally{Marshal.FreeHGlobal(p);}}
 public void Assign(IntPtr process){if(!AssignProcessToJobObject(handle,process))throw new Exception("JOB_ASSIGN");}
 public P8OwnedProcessIdentity Observe(int id){return new P8OwnedProcessIdentity(id,handle);}
 public bool StillOwns(P8OwnedProcessIdentity identity){return identity.Validate(handle);}
 public uint Active(){int size=Marshal.SizeOf(typeof(Accounting));IntPtr p=Marshal.AllocHGlobal(size);try{if(!QueryInformationJobObject(handle,1,p,(uint)size,IntPtr.Zero))throw new Exception("JOB_QUERY");return Marshal.PtrToStructure<Accounting>(p).Active;}finally{Marshal.FreeHGlobal(p);}}
 public int[] Pids(){int size=8+IntPtr.Size*32;IntPtr p=Marshal.AllocHGlobal(size);try{if(!QueryInformationJobObject(handle,3,p,(uint)size,IntPtr.Zero))throw new Exception("JOB_PID_QUERY");int count=Marshal.ReadInt32(p,4);if(count<0||count>32)throw new Exception("JOB_PID_CAP");var result=new int[count];for(int i=0;i<count;i++)result[i]=checked((int)Marshal.ReadIntPtr(p,8+i*IntPtr.Size).ToInt64());return result;}finally{Marshal.FreeHGlobal(p);}}
 public void Stop(){if(!TerminateJobObject(handle,97))throw new Exception("JOB_TERMINATE");}
 public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
}
public sealed class P8CappedStream {
 public volatile bool Exceeded;public long Bytes;
 public async Task Copy(Stream input,string path){using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){byte[] buffer=new byte[8192];int count;while((count=await input.ReadAsync(buffer,0,buffer.Length))>0){if(Bytes+count>2097152){Exceeded=true;return;}await output.WriteAsync(buffer,0,count);Bytes+=count;}await output.FlushAsync();}}
}
'@
  $job=[P8RulesJob]::new()
  $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$node;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
  $info.WorkingDirectory=$root;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  foreach($arg in @($entry,(Join-Path $root 'approved-plan.json'),$PlanSha256)){$info.ArgumentList.Add($arg)}
  $info.Environment.Clear()
  $environment=@{
    SystemRoot=$env:SystemRoot;WINDIR=$env:WINDIR;PATH=((Split-Path $plan.java -Parent)+';'+(Split-Path $node -Parent));CI='1';NO_UPDATE_NOTIFIER='1';
    HOME=(Join-Path $root 'home');USERPROFILE=(Join-Path $root 'home');TEMP=(Join-Path $root 'temp');TMP=(Join-Path $root 'temp');
    APPDATA=(Join-Path $root 'appdata');LOCALAPPDATA=(Join-Path $root 'localappdata');XDG_CONFIG_HOME=(Join-Path $root 'home');
    GOOGLE_CLOUD_PROJECT=$plan.project;GCLOUD_PROJECT=$plan.project;
    FIRESTORE_EMULATOR_HOST='127.0.0.1:8095';
    PAL_APPROVED_P8_CONNECTED_AUTHORING_R04='DUKE_ONE_RUN';
    METADATA_SERVER_DETECTION='none'
  }
  foreach($key in $environment.Keys){$info.Environment[$key]=[string]$environment[$key]}
  $stage='HOST';$process=[Diagnostics.Process]::new();$process.StartInfo=$info
  if(-not $process.Start()){throw 'HOST_START'}
  # No child can start before host's GO gate. Assignment failure kills only this
  # exact Process handle; never search for/adopt a PID or executable by name.
  try{$job.Assign($process.Handle)}catch{
    if(-not $process.HasExited){$process.Kill();if(-not $process.WaitForExit(5000)){$code=97;throw 'UNASSIGNED_HOST_STOP_UNCERTAIN'}};throw
  }
  $stdout=[P8CappedStream]::new();$stderr=[P8CappedStream]::new()
  $outTask=$stdout.Copy($process.StandardOutput.BaseStream,(Join-Path $root 'host.stdout'))
  $errTask=$stderr.Copy($process.StandardError.BaseStream,(Join-Path $root 'host.stderr'))
  $hostBudget=Get-P8RemainingBudget $clock.ElapsedMilliseconds 190000 210000
  if($hostBudget -lt 60000){throw 'INSUFFICIENT_HOST_BUDGET'}
  $process.StandardInput.Write("GO $PlanSha256 $hostBudget`n");$process.StandardInput.Flush()
  $seen=[Collections.Generic.HashSet[int]]::new();$listenersApproved=$false;$consoleIds=[Collections.Generic.HashSet[int]]::new()
  $runtimeRoles=[Collections.Generic.HashSet[string]]::new();$consoleParents=[Collections.Generic.HashSet[string]]::new()
  while(-not $process.HasExited){
    if($clock.ElapsedMilliseconds -ge 210000){throw 'SUPERVISOR_TIMEOUT'}
    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}
    $null=Assert-P8EvidenceBudget
    $jobIds=@($job.Pids())
    # Observe retained host first so helper parent/creation binding never relies
    # on enumeration order or on an unrelated process with a recycled PID.
    $orderedIds=@($jobIds|Where-Object{$_ -eq $process.Id})+@($jobIds|Where-Object{$_ -ne $process.Id})
    foreach($processId in $orderedIds){
      if($seen.Add($processId)){
        $identity=$job.Observe($processId);$retainIdentity=$false
        try{
          # Persist raw kernel observation/error BEFORE any identity classification.
          $observation=@{ProcessId=$identity.ProcessId;InExactJob=$identity.InJob;KernelImage=$identity.Image;
            KernelParentProcessId=$identity.ParentProcessId;
            CreationFileTimeUtc=$identity.CreationFileTimeUtc;KernelError=$identity.Error;Status='OBSERVED_NOT_YET_VALIDATED'}
          [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'process-identities.jsonl'),(($observation|ConvertTo-Json -Compress)+"`n"))
          # Nullable CIM fields are diagnostics only, never image authority.
          try{
            $row=Get-CimInstance Win32_Process -Filter ('ProcessId='+$processId) -OperationTimeoutSec 2
            $diagnostic=@{ProcessId=$processId;Kind='CIM_DIAGNOSTIC';Row=$($row|Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine,CreationDate)}
          }catch{$diagnostic=@{ProcessId=$processId;Kind='CIM_DIAGNOSTIC_ERROR';Error=$_.Exception.Message}}
          [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'process-identities.jsonl'),(($diagnostic|ConvertTo-Json -Depth 4 -Compress)+"`n"))
          $parent=$runtimeIdentities[[int]$observation.KernelParentProcessId];$launchLabel=''
          if($processId -ne $process.Id -and $null -eq $parent -and
            $observation.KernelParentProcessId -in $jobIds -and -not $seen.Contains([int]$observation.KernelParentProcessId)){
            # Parent has not yet been classified in this snapshot. Defer this
            # child, preserving its observation, rather than relying on PID order.
            $null=$seen.Remove($processId);continue
          }
          if($null -ne $parent){$parent.LiveKernelBinding=$job.StillOwns($parent.Identity)}
          if($processId -ne $process.Id -and $observation.KernelImage -ine $console -and $null -ne $parent -and $parent.Role -ceq 'HOST_NODE'){
            $launchLabel=Read-P8ExactLaunchRecord $processId $plan
          }
          $classification=Assert-P8KernelImageIdentity $observation $node $java $console $process.Id $parent $runtimeRoles $consoleParents $launchLabel
          $image=$classification.Image
          $null=Require-PlainPath $image
          if($image -ieq $node){Require-Pin $image 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'}
          elseif($image -ieq $java){Require-Pin $image 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'}
          else{Require-Pin $image 1003520 'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11'}
          if(-not $job.StillOwns($identity)){throw 'JOB_MEMBERSHIP_CHANGED'}
          if($classification.Role -ceq 'CONSOLE_HELPER'){
            $null=$consoleParents.Add($classification.ParentKey);$null=$consoleIds.Add($processId)
            $helperListeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.OwningProcess -eq $processId})
            [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='CONSOLE_ADMISSION';processId=$processId;
              rows=@($helperListeners|Select-Object LocalAddress,LocalPort,OwningProcess)}|ConvertTo-Json -Depth 5 -Compress)+"`n"))
            if($helperListeners.Count){throw 'CONSOLE_LISTENER_FORBIDDEN'}
          }
          else{
            $null=$runtimeRoles.Add($classification.Role)
            $runtimeIdentities[$processId]=@{Observation=$observation;Role=$classification.Role;Identity=$identity;LiveKernelBinding=$true}
          }
          # Retain helper handles too, without granting helper parent authority.
          $retainedIdentities.Add($identity);$retainIdentity=$true
          [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'process-identities.jsonl'),((@{ProcessId=$processId;CreationFileTimeUtc=$identity.CreationFileTimeUtc;Role=$classification.Role;ParentKey=$classification.ParentKey;Status='KERNEL_IMAGE_PIN_VALIDATED'}|ConvertTo-Json -Compress)+"`n"))
        }finally{if(-not $retainIdentity){$identity.Dispose()}}
      }
    }
    if(-not $listenersApproved -and (Test-Path -LiteralPath (Join-Path $root 'engines-ready.json'))){
      $ownedIds=@($job.Pids())
      if(@($ownedIds|Where-Object{-not $seen.Contains([int]$_)}).Count){Start-Sleep -Milliseconds 20;continue}
      $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
      # Raw observed rows precede all address/port/owner classification, including
      # rejected rows. Reserved rows also expose conflicts owned outside this Job.
      $ownedRows=@($listeners|Where-Object{$_.OwningProcess -in $ownedIds}|Select-Object LocalAddress,LocalPort,OwningProcess)
      $reservedRows=@($listeners|Where-Object{$_.LocalPort -in @(8095,8096,9152)}|Select-Object LocalAddress,LocalPort,OwningProcess)
      [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='ENGINES_READY_BEFORE_CLASSIFICATION';
        ownedProcessIds=$ownedIds;ownedRows=$ownedRows;reservedRows=$reservedRows}|ConvertTo-Json -Depth 5 -Compress)+"`n"))
      $firestoreIdentities=@($runtimeIdentities.Values|Where-Object{$_.Role -ceq 'FIRESTORE_JAVA'})
      if($firestoreIdentities.Count -ne 1){throw 'FIRESTORE_LISTENER_KERNEL_IDENTITY'}
      $firestoreIdentity=$firestoreIdentities[0];$firestoreIdentity.LiveKernelBinding=$job.StillOwns($firestoreIdentity.Identity)
      $internalListener=Assert-P8OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java 0
      $latchedInternalPort=$internalListener.port
      Write-NewText (Join-Path $root 'listener-ownership.json') (@{fixedPorts=@(8095,8096,9152);
        ownedRows=$ownedRows;internalFirestoreListener=$internalListener}|ConvertTo-Json -Depth 5)
      $process.StandardInput.Write("READY $PlanSha256`n");$process.StandardInput.Flush();$listenersApproved=$true
    }
    if($listenersApproved -and -not $listenersRechecked -and (Test-Path -LiteralPath (Join-Path $root 'matrix-complete.json'))){
      $ownedIds=@($job.Pids());$listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
      $ownedRows=@($listeners|Where-Object{$_.OwningProcess -in $ownedIds}|Select-Object LocalAddress,LocalPort,OwningProcess)
      $reservedRows=@($listeners|Where-Object{$_.LocalPort -in @(8095,8096,9152,$latchedInternalPort)}|Select-Object LocalAddress,LocalPort,OwningProcess)
      [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='MATRIX_COMPLETE_BEFORE_CLASSIFICATION';
        ownedProcessIds=$ownedIds;ownedRows=$ownedRows;reservedRows=$reservedRows;latchedInternalPort=$latchedInternalPort}|ConvertTo-Json -Depth 5 -Compress)+"`n"))
      $firestoreIdentity.LiveKernelBinding=$job.StillOwns($firestoreIdentity.Identity)
      $rechecked=Assert-P8OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort
      Write-NewText (Join-Path $root 'listener-recheck.json') ($rechecked|ConvertTo-Json -Depth 4)
      $listenersRechecked=$true;$process.StandardInput.Write("RECHECK $PlanSha256`n");$process.StandardInput.Flush()
    }
    Start-Sleep -Milliseconds 100
  }
  $stage='SHUTDOWN_PROOF'
  if($job.Active() -ne 0){throw 'DESCENDANT_REMAINS'}
  if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask),(Get-P8RemainingBudget $clock.ElapsedMilliseconds 5000 210000))){throw 'STREAM_DRAIN'}
  if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}
  if($process.ExitCode -ne 0){throw 'HOST_FAILED'}
  if(-not $listenersRechecked){throw 'MISSING_LISTENER_RECHECK'}
  if(-not ([IO.File]::ReadAllText((Join-Path $root 'host.stdout')).Contains('P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP'))){throw 'MISSING_RESULT'}
  $resultFiles=@{host='host-result.json';matrix='matrix-result.json';snapshot='final-owned-records.json'};$parsed=@{}
  foreach($key in $resultFiles.Keys){
    $name=Join-Path $root $resultFiles[$key];$null=Require-PlainPath $name
    $cap=if($key -ceq 'snapshot'){131072}else{524288}
    if((Get-Item -LiteralPath $name).Length -gt $cap){throw 'RESULT_BYTES'}
    $parsed[$key]=[IO.File]::ReadAllText($name)|ConvertFrom-Json -Depth 100
  }
  $snapshotPath=Join-Path $root 'final-owned-records.json'
  Assert-P8ConnectedResult $parsed.host $parsed.matrix $parsed.snapshot $plan.ownedPaths `
    (Get-FileHash -LiteralPath $snapshotPath -Algorithm SHA256).Hash.ToLowerInvariant() (Get-Item -LiteralPath $snapshotPath).Length $hostBudget
  $null=Assert-P8EvidenceBudget
  $primaryOutcome='PASS';$code=0
}catch{
  $primaryOutcome='FAILED';$primaryError=$_.Exception.Message
  Write-Output ('P8_LOCAL_FAIL|'+$stage+'|'+$_.Exception.Message+'|EVIDENCE_RETAINED')
}finally{
  if($null -ne $job){
    try{
      if($job.Active() -ne 0){
        $forcedStop=$true;$code=1;$job.Stop();$stopUntil=$clock.ElapsedMilliseconds+(Get-P8RemainingBudget $clock.ElapsedMilliseconds 10000)
        while($job.Active() -ne 0 -and $clock.ElapsedMilliseconds -lt $stopUntil){Start-Sleep -Milliseconds 100}
      }
      if($job.Active() -ne 0){throw 'JOB_REMAINS'}
      if($workspaceOwned -and $null -ne $seen){
        $stoppedRows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $scopedStoppedRows=@($stoppedRows|Where-Object{$_.OwningProcess -in @($seen) -or $_.LocalPort -in @(8095,8096,9152,$latchedInternalPort)}|Select-Object LocalAddress,LocalPort,OwningProcess)
        [P8ConnectedEvidence]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='AFTER_JOB_STOP_BEFORE_CLASSIFICATION';
          capturedProcessIds=@($seen);rows=$scopedStoppedRows;latchedInternalPort=$latchedInternalPort}|ConvertTo-Json -Depth 5 -Compress)+"`n"))
        Assert-P8StoppedListenerSet $stoppedRows @($seen) $latchedInternalPort
        Write-NewText (Join-Path $root 'listener-stopped.json') (@{ownedProcessesAbsent=$true;fixedPortsAbsent=$true;
          latchedInternalPort=$latchedInternalPort;latchedInternalPortAbsent=$true}|ConvertTo-Json)
      }
      $closureOutcome='OWNED_PROCESSES_AND_LISTENERS_ABSENT'
    }catch{$closureOutcome='UNCERTAIN';$closureError=$_.Exception.Message;$code=97;Write-Output 'P8_LOCAL_SHUTDOWN_UNCERTAIN|PRESERVE_EVERYTHING'}finally{$job.Dispose()}
  }else{$closureOutcome='NO_OWNED_JOB_STARTED'}
  if($null -ne $outTask -and $null -ne $errTask){
    try{if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask),(Get-P8RemainingBudget $clock.ElapsedMilliseconds 5000))){throw 'FINAL_STREAM_DRAIN'}}
    catch{$closureOutcome='UNCERTAIN';$closureError=$_.Exception.Message;$code=97}
  }
  if($workspaceOwned){
    try{$null=Assert-P8EvidenceBudget}catch{$code=97;$closureError=$_.Exception.Message}
  }
  if($workspaceOwned -and (Test-Path -LiteralPath (Join-Path $root 'RUN_STARTED'))){
    if($clock.ElapsedMilliseconds -ge 240000){$code=98;$closureError='OVERALL_DEADLINE_EXCEEDED'}
    try{Write-NewText (Join-Path $root 'supervisor-result.json') (@{sourceVersion='9ff585eba63032d89a9200120ab3a878b2695de3462bbfbf146f718d85f9f3c8';
      exitCode=$code;elapsedMs=$clock.ElapsedMilliseconds;stage=$stage;primaryOutcome=$primaryOutcome;primaryError=$primaryError;
      closureOutcome=$closureOutcome;closureError=$closureError;forcedStop=$forcedStop;cleanup='NONE_RETAIN_ALL_EVIDENCE'}|ConvertTo-Json)}catch{$code=97}
  }
  if($null -ne $process){$process.Dispose()}
  foreach($retained in $retainedIdentities){$retained.Dispose()}
}
if($code -eq 0){Write-Output 'P8_LOCAL_SUPERVISOR_PASS|SYNTHETIC_ONLY|NO_DEPLOYMENT|EVIDENCE_RETAINED'}
exit $code
