# RUNTIME SOURCE ONLY. Do not dot-source/invoke under offline preparation.
# Caller must run inside an independently bounded, explicitly approved worker.
# Reuses the state returned by reviewed Start-OwnedLocalService, not a PID/name search.
function Read-PalLoopbackListenerSnapshot([long]$owner){
  try{
    if($owner -le 0){throw 'DENIED'}
    $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.OwningProcess -eq $owner -or $_.LocalPort -eq 41937})
    if($rows.Count -gt 16){throw 'DENIED'}
    foreach($row in $rows){[pscustomobject]@{LocalAddress=$row.LocalAddress;LocalPort=$row.LocalPort;OwningProcess=$row.OwningProcess}}
  }catch{throw 'LOOPBACK_OS_OBSERVATION_DENIED'}
}
function Read-PalLoopbackRunningSnapshot([object]$owned,[long]$elapsedMs){
  try{
    if($null -eq $owned -or -not $owned.Started -or $owned.Stopped -or $null -eq $owned.Process){throw 'DENIED'}
    $process=$owned.Process;$process.Refresh()
    if($process.HasExited){throw 'DENIED'}
    $owner=[long]$process.Id;$ticks=[long]$process.StartTime.ToUniversalTime().Ticks
    $executable=$process.MainModule.FileName
    $rows=@(Read-PalLoopbackListenerSnapshot $owner)
    # Recheck held identity after the port read; an earlier snapshot alone cannot
    # bind a new process or certify a process that exited during observation.
    $process.Refresh()
    if($process.HasExited -or $process.Id -ne $owner -or $process.StartTime.ToUniversalTime().Ticks -ne $ticks){throw 'DENIED'}
    return [pscustomobject]@{Pid=$owner;StartTicks=$ticks;ElapsedMs=$elapsedMs;ExecutablePath=$executable;Listeners=$rows}
  }catch{throw 'LOOPBACK_OS_OBSERVATION_DENIED'}
}
function Read-PalLoopbackStoppedSnapshot([long]$owner,[long]$startTicks,[long]$elapsedMs){
  try{
    if($owner -le 0 -or $startTicks -le 0){throw 'DENIED'}
    # Enumerating with ErrorAction Stop distinguishes a successful absence read
    # from an access/provider error. PID reuse is conservatively NOT absence.
    $present=@(Get-Process -ErrorAction Stop|Where-Object{$_.Id -eq $owner})
    $rows=@(Read-PalLoopbackListenerSnapshot $owner)
    $presentAgain=@(Get-Process -ErrorAction Stop|Where-Object{$_.Id -eq $owner})
    return [pscustomobject]@{Pid=$owner;StartTicks=$startTicks;ElapsedMs=$elapsedMs;
      ProcessAbsent=($present.Count -eq 0 -and $presentAgain.Count -eq 0);Listeners=$rows}
  }catch{throw 'LOOPBACK_OS_OBSERVATION_DENIED'}
}
