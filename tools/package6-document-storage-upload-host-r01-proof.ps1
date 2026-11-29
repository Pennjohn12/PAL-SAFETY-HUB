# SOURCE ONLY definitions. The separately approved/pinned supervisor must import
# reviewed process/ACL helpers first. Nothing runs by dot-sourcing this file.
function ConvertFrom-P6ProviderProcessReceipt([string]$Json,[string]$Nonce,[string]$Phase,[string]$Node,[int]$ParentId) {
  if($Nonce -cnotmatch '\A[a-f0-9]{64}\z' -or $Phase -cnotin @('SOURCE','SDK') -or $ParentId -le 0 -or
    $Node -cne 'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe' -or
    [Text.Encoding]::UTF8.GetByteCount($Json) -gt 512){throw 'P6_PROVIDER_PROOF_INVALID'}
  $document=$null
  try {
    $document=[Text.Json.JsonDocument]::Parse($Json)
    if($document.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object){throw 'P6_PROVIDER_PROOF_INVALID'}
    $properties=@($document.RootElement.EnumerateObject());$names=@($properties|ForEach-Object{$_.Name})
    if($properties.Count -ne 6 -or @($names|Select-Object -Unique).Count -ne 6 -or
      (@($names|Sort-Object) -join '|') -cne 'executable|nonce|parentPid|phase|pid|version'){throw 'P6_PROVIDER_PROOF_INVALID'}
    foreach($name in @('nonce','phase','executable')){if($document.RootElement.GetProperty($name).ValueKind -ne [Text.Json.JsonValueKind]::String){throw 'P6_PROVIDER_PROOF_INVALID'}}
    $version=0;$childId=0;$parent=0
    if(-not $document.RootElement.GetProperty('version').TryGetInt32([ref]$version) -or $version -ne 1 -or
      -not $document.RootElement.GetProperty('pid').TryGetInt32([ref]$childId) -or $childId -le 0 -or $childId -eq $ParentId -or
      -not $document.RootElement.GetProperty('parentPid').TryGetInt32([ref]$parent) -or $parent -ne $ParentId -or
      $document.RootElement.GetProperty('nonce').GetString() -cne $Nonce -or
      $document.RootElement.GetProperty('phase').GetString() -cne $Phase -or
      $document.RootElement.GetProperty('executable').GetString() -cne $Node){throw 'P6_PROVIDER_PROOF_INVALID'}
    return $childId
  } catch {throw 'P6_PROVIDER_PROOF_INVALID'} finally {if($null -ne $document){$document.Dispose()}}
}
function Confirm-P6ProviderProcessAbsent([int]$ChildId,[scriptblock]$Probe) {
  if($ChildId -le 0 -or $null -eq $Probe){throw 'P6_PROVIDER_SHUTDOWN_UNVERIFIED'}
  try {$rows=@(& $Probe $ChildId);if($rows.Count -ne 0){throw 'P6_PROVIDER_SHUTDOWN_UNVERIFIED'}}
  catch {throw 'P6_PROVIDER_SHUTDOWN_UNVERIFIED'}
  return $true
}
function Get-P6ProviderProofFailure($Proof) {
  # A primary execution failure and an uncertain shutdown are independent.
  # Preserve the former without calling a positively verified shutdown unsafe.
  if($null -eq $Proof -or $null -ne $Proof.ProofFailure -or $Proof.ShutdownVerified -ne $true){return 'P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN'}
  if($Proof.PrimaryFailure -cin @('P6_PROVIDER_TREE_PROBE_FAILED','P6_PROVIDER_STOP_OBSERVATION_CAP','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS')){return 'P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN'}
  if($null -ne $Proof.PrimaryFailure){
    if($Proof.PrimaryFailure -cin @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_START_FAILED','STREAM_DRAIN_FAILED','P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN','P6_PROVIDER_BUDGET_INVALID')){return $Proof.PrimaryFailure}
    return 'P6_PROVIDER_PROCESS_FAILED'
  }
  if($null -eq $Proof.Result){return 'P6_PROVIDER_PROCESS_FAILED'}
  return $null
}
function Get-P6ProviderObservedBudgetFailure([long]$ElapsedMs,[int]$BudgetMs) {
  if($ElapsedMs -lt 0 -or $BudgetMs -notin @(120000,30000)){return 'P6_PROVIDER_BUDGET_INVALID'}
  if($ElapsedMs -ge $BudgetMs){return 'P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN'}
  return $null
}
function Invoke-P6ProviderProcessProof([string]$Node,[string[]]$Arguments,[string]$Root,[string]$Phase,[string]$Nonce,[hashtable]$Environment) {
  $expectedRoot='C:\Users\JVPAN\AppData\Local\Temp\pal-p6-document-storage-upload-host-r01'
  $expectedNode='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
  if($Root -cne $expectedRoot -or $Node -cne $expectedNode -or $Phase -cnotin @('SOURCE','SDK') -or
    $Nonce -cnotmatch '\A[a-f0-9]{64}\z' -or $null -eq $Environment){throw 'P6_PROVIDER_PROOF_SCOPE'}
  # These helpers are imported by the supervisor from the existing pinned
  # package8-current-source-registry-validation.ps1, not reimplemented here.
  Require-ExactWorkspaceAcl $Root
  Require-OwnedFile $Node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  $prefix=$Phase.ToLowerInvariant();$proof=Join-Path $Root ($prefix+'.pid.json')
  Require-Absent $proof
  $childEnvironment=$Environment.Clone();$childEnvironment['PAL_P6_PROVIDER_NONCE']=$Nonce;$childEnvironment['PAL_P6_PROVIDER_PROOF_PATH']=$proof
  # Fresh Storage Upload-only r01 proposal: same120s/30s budgets; no authority to repeat old checks.
  # Polling includes bounded CIM operations; this is not an OS hard-real-time
  # guarantee. Observe probe/stop/exit evidence separately from child results.
  $limit=if($Phase -ceq 'SOURCE'){120000}else{30000};$cap=if($Phase -ceq 'SOURCE'){1048576}else{65536}
  $startedUtc=[DateTime]::UtcNow.ToString('o');$script:P6ProviderClock=[Diagnostics.Stopwatch]::StartNew()
  $script:P6ProviderSupervisionStats=@{ProbeCount=0;ProbeTotalMs=0;ProbeMaxMs=0;ProbeFailures=0;PreStopObservations=@()}
  $result=$null;$primary=$null;$proofFailure=$null;$verified=$false;$childId=$null
  try {
    $result=Invoke-BoundedCapped $Node $Arguments $Root (Join-Path $Root ($prefix+'.stdout')) (Join-Path $Root ($prefix+'.stderr')) $limit $cap $childEnvironment
  } catch {
    $primary=if($_.Exception.Message -cin @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','PROCESS_START_FAILED','P6_PROVIDER_TREE_PROBE_FAILED','P6_PROVIDER_STOP_OBSERVATION_CAP')){$_.Exception.Message}else{'P6_PROVIDER_PROCESS_FAILED'}
  }
  $workerElapsed=$script:P6ProviderClock.ElapsedMilliseconds
  # The shared helper can observe natural exit after its last deadline poll.
  # Conservatively refuse late/uncertain completion even if ExitCode is zero;
  # retain that exit result and diagnostics, never silently extend the budget.
  if($null -eq $primary -and $null -ne $result){$primary=Get-P6ProviderObservedBudgetFailure $workerElapsed $limit}
  # Run even when the helper failed, without replacing its primary failure.
  # Only a valid owned launch receipt supplies a PID to the independent probe.
  # Missing/malformed proof stays unresolved; this wrapper never kills a PID.
  try {
    Require-ExactWorkspaceAcl $Root
    $item=Get-Item -LiteralPath $proof -Force -ErrorAction Stop
    if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $proof -or $item.Length -lt 2 -or $item.Length -gt 512 -or
      (Get-OwnerSid $proof) -cne $currentSid){throw 'P6_PROVIDER_PROOF_INVALID'}
    $stream=[IO.File]::Open($proof,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
    try {
      if($stream.Length -lt 2 -or $stream.Length -gt 512){throw 'P6_PROVIDER_PROOF_INVALID'}
      $bytes=[byte[]]::new([int]$stream.Length);$stream.ReadExactly($bytes);$text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
    } finally {$stream.Dispose()}
    $childId=ConvertFrom-P6ProviderProcessReceipt $text $Nonce $Phase $Node $PID
    $verified=Confirm-P6ProviderProcessAbsent $childId {param($recordedId) Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = '+$recordedId) -OperationTimeoutSec 5 -ErrorAction Stop}
  } catch {$proofFailure=if($_.Exception.Message -ceq 'P6_PROVIDER_SHUTDOWN_UNVERIFIED'){'P6_PROVIDER_SHUTDOWN_UNVERIFIED'}else{'P6_PROVIDER_PROOF_INVALID'}}
  [pscustomobject]@{Result=$result;PrimaryFailure=$primary;ProofFailure=$proofFailure;ShutdownVerified=$verified;ChildPid=$childId;
    StartedUtc=$startedUtc;FinishedUtc=[DateTime]::UtcNow.ToString('o');WorkerObservedElapsedMs=$workerElapsed;
    ObservedElapsedMs=$script:P6ProviderClock.ElapsedMilliseconds;Supervision=$script:P6ProviderSupervisionStats}
}
