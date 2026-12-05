# SOURCE ONLY: provider-specific variants of the two reviewed process-tree
# helpers. Original historical helpers/evidence are not edited. Import only
# after separately approved source/tool pins. No function runs on import.
function Update-TrackedDescendants([System.Collections.Generic.HashSet[int]]$tracked) {
  $probeClock=[Diagnostics.Stopwatch]::StartNew()
  try {
    $rows=@(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId -OperationTimeoutSec 5 -ErrorAction Stop)
    $changed=$true
    while($changed){$changed=$false;foreach($row in $rows){$id=[int]$row.ProcessId;$parent=[int]$row.ParentProcessId
      if($tracked.Contains($parent)-and -not $tracked.Contains($id)){[void]$tracked.Add($id);$changed=$true}}}
  } catch {$script:P6ProviderSupervisionStats.ProbeFailures++;throw 'P6_PROVIDER_TREE_PROBE_FAILED'}
  finally {
    $elapsed=$probeClock.ElapsedMilliseconds;$script:P6ProviderSupervisionStats.ProbeCount++
    $script:P6ProviderSupervisionStats.ProbeTotalMs+=$elapsed
    $script:P6ProviderSupervisionStats.ProbeMaxMs=[Math]::Max($script:P6ProviderSupervisionStats.ProbeMaxMs,$elapsed)
  }
}
function Stop-ExactTree([int]$rootId,[System.Collections.Generic.HashSet[int]]$tracked=$null) {
  # Capture the state BEFORE the existing owned-tree stop, not only absence
  # afterward. This is observational; it never converts a timeout to a pass.
  $present=$null
  try {$present=@(Get-Process -Id $rootId -ErrorAction SilentlyContinue).Count -ne 0}catch{}
  if($script:P6ProviderSupervisionStats.PreStopObservations.Count -lt 8){
    $script:P6ProviderSupervisionStats.PreStopObservations+=@{ElapsedMs=$script:P6ProviderClock.ElapsedMilliseconds;RootPresent=$present}
  } else {throw 'P6_PROVIDER_STOP_OBSERVATION_CAP'}
  if($tracked -eq $null){$tracked=[System.Collections.Generic.HashSet[int]]::new()};[void]$tracked.Add($rootId)
  # A failed tree observation stays uncertain; it is not authority to kill
  # arbitrary processes or claim verified cleanup. Same fail-closed boundary.
  Update-TrackedDescendants $tracked
  $ids=@($tracked|Sort-Object -Descending)
  foreach($id in $ids){Stop-Process -Id $id -Force -ErrorAction SilentlyContinue}
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  do{if(@($ids|Where-Object{Get-Process -Id $_ -ErrorAction SilentlyContinue}).Count -eq 0){return};Start-Sleep -Milliseconds 100}
  while([DateTime]::UtcNow -lt $deadline)
  throw 'PROCESS_TREE_TERMINATION_FAILED'
}
