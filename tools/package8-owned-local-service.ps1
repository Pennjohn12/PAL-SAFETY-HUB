# Definitions only. Caller imports exact pinned process/stream helpers, validates
# executable/arguments/environment/root provenance, and retains its owned lock.
function Start-OwnedLocalService([string]$file,[string[]]$arguments,[string]$workingDirectory,
  [string]$stdout,[string]$stderr,[hashtable]$environment,[long]$maximum=2097152,[switch]$InjectAfterStart){
  Require-Absent $stdout;Require-Absent $stderr
  $state=[pscustomobject]@{Process=$null;Tracked=[System.Collections.Generic.HashSet[int]]::new();
    OutFile=$null;ErrFile=$null;OutBound=$null;ErrBound=$null;OutCopy=$null;ErrCopy=$null;Started=$false;Stopped=$false}
  try{
    # Both sinks open before process creation; no output can escape to console.
    $state.OutFile=[IO.File]::Open($stdout,'CreateNew','Write')
    $state.ErrFile=[IO.File]::Open($stderr,'CreateNew','Write')
    $state.OutBound=[PalBoundedWriteStream]::new($state.OutFile,$maximum)
    $state.ErrBound=[PalBoundedWriteStream]::new($state.ErrFile,$maximum)
    $info=[Diagnostics.ProcessStartInfo]::new($file);$info.WorkingDirectory=$workingDirectory
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.Arguments=(($arguments|ForEach-Object{Quote-WindowsArgument $_})-join ' ')
    $info.EnvironmentVariables.Clear();foreach($key in $environment.Keys){$info.EnvironmentVariables[$key]=[string]$environment[$key]}
    $state.Process=[Diagnostics.Process]::new();$state.Process.StartInfo=$info
    if(-not $state.Process.Start()){throw 'SERVICE_START_FAILED'}
    $state.Started=$true;$null=$state.Process.Handle;[void]$state.Tracked.Add($state.Process.Id)
    if($InjectAfterStart){throw 'SERVICE_TEST_SETUP_FAILURE'}
    $state.OutCopy=$state.Process.StandardOutput.BaseStream.CopyToAsync($state.OutBound)
    $state.ErrCopy=$state.Process.StandardError.BaseStream.CopyToAsync($state.ErrBound)
    return $state
  }catch{
    # Termination/drain uncertainty must propagate to the caller, not get hidden
    # behind the generic startup failure. Its lock must then remain retained.
    Stop-OwnedLocalService $state
    throw 'SERVICE_START_FAILED'
  }
}

function Stop-OwnedLocalService([object]$state){
  if($null -eq $state -or $state.Stopped){return}
  try{
    if($state.Started){
      Stop-ExactTree $state.Process.Id $state.Tracked
      Wait-CopyTasks $state.OutCopy $state.ErrCopy
      $state.Stopped=$true
      if($state.OutBound.Exceeded -or $state.ErrBound.Exceeded){throw 'SERVICE_OUTPUT_CAP'}
    }
    $state.Stopped=$true
  }catch{
    if(-not $state.Stopped){throw 'SERVICE_TERMINATION_UNCERTAIN'}
    throw
  }finally{
    try{
      if($state.OutBound){$state.OutBound.Dispose()};if($state.ErrBound){$state.ErrBound.Dispose()}
      if($state.OutFile){$state.OutFile.Dispose()};if($state.ErrFile){$state.ErrFile.Dispose()}
      if($state.Process){$state.Process.Dispose()}
    }catch{throw 'SERVICE_TERMINATION_UNCERTAIN'}
  }
}

function Wait-OwnedLoopbackService([object]$state,[int]$port,[int]$maximumMs=45000){
  if($port -ne 8095 -or $maximumMs -lt 1 -or $maximumMs -gt 45000){throw 'SERVICE_SCOPE'}
  $watch=[Diagnostics.Stopwatch]::StartNew()
  while($watch.ElapsedMilliseconds -lt $maximumMs){
    if($state.Process.HasExited){throw 'SERVICE_EARLY_EXIT'}
    if($state.OutBound.Exceeded -or $state.ErrBound.Exceeded){throw 'SERVICE_OUTPUT_CAP'}
    Update-TrackedDescendants $state.Tracked
    $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -eq $port})
    if($rows.Count){
      # Refuse a raced unrelated listener or wildcard/non-loopback binding.
      if(@($rows|Where-Object{$_.OwningProcess -ne $state.Process.Id -or $_.LocalAddress -cne '127.0.0.1'}).Count){throw 'SERVICE_LISTENER_OWNER'}
      return
    }
    Start-Sleep -Milliseconds 100
  }
  throw 'SERVICE_READY_TIMEOUT'
}
