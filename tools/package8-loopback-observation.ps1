# INACTIVE pure snapshot policy. No OS/process/port queries, timers or file writes.
# A future reviewed supervisor must supply authentic independently read snapshots.
function Test-PalLoopbackInteger([object]$value){
  return $value -is [int] -or $value -is [long] -or $value -is [uint32] -or $value -is [uint16]
}
function Test-PalLoopbackFields([object]$value,[string[]]$names){
  if($null -eq $value -or $value -isnot [pscustomobject]){return $false}
  $properties=@($value.PSObject.Properties)
  if($properties.Count -ne $names.Count){return $false}
  foreach($property in $properties){if($property.MemberType -ne 'NoteProperty' -or $property.Name -cnotin $names){return $false}}
  return $true
}
function Get-PalLoopbackListenerDecision([object[]]$rows,[long]$owner,[scriptblock]$fields,[scriptblock]$integer){
  if($null -eq $rows -or $rows.Count -gt 16 -or $owner -le 0){return 'DENIED'}
  $seen=0
  foreach($row in $rows){
    if(-not (& $fields $row @('LocalAddress','LocalPort','OwningProcess'))){return 'DENIED'}
    if(-not (& $integer $row.LocalPort) -or -not (& $integer $row.OwningProcess) -or
      $row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.OwningProcess -le 0 -or $row.LocalAddress -isnot [string]){return 'DENIED'}
    # Input is the union of all listeners owned by this child and all listeners
    # on the reserved port. Unrelated rows cannot establish or replace ownership.
    if($row.OwningProcess -ne $owner -and $row.LocalPort -ne 41937){continue}
    if($row.OwningProcess -ne $owner -or $row.LocalPort -ne 41937 -or $row.LocalAddress -cne '127.0.0.1'){return 'DENIED'}
    $seen++;if($seen -gt 1){return 'DENIED'}
  }
  if($seen -eq 1){return 'BOUND'};return 'ABSENT'
}
function New-PalLoopbackObservation {
  $fields=${function:Test-PalLoopbackFields};$integer=${function:Test-PalLoopbackInteger};$classify=${function:Get-PalLoopbackListenerDecision}
  $state=@{Pid=0L;StartTicks=0L;LastElapsed=-1L;Bound=$false;Failed=$false;Finished=$false}
  $observe={param([object]$snapshot)
    if($state.Failed -or $state.Finished){return $false}
    try{
      if(-not (& $fields $snapshot @('Pid','StartTicks','ElapsedMs','ExecutablePath','Listeners'))){throw 'DENIED'}
      foreach($key in @('Pid','StartTicks','ElapsedMs')){if(-not (& $integer $snapshot.$key)){throw 'DENIED'}}
      if($snapshot.Pid -le 0 -or $snapshot.StartTicks -le 0 -or $snapshot.ElapsedMs -lt $state.LastElapsed -or
        $snapshot.ElapsedMs -lt 0 -or $snapshot.ElapsedMs -ge 75000 -or $snapshot.ExecutablePath -cne
        'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe' -or
        $snapshot.Listeners -isnot [array]){throw 'DENIED'}
      if($state.Pid -eq 0){$state.Pid=[long]$snapshot.Pid;$state.StartTicks=[long]$snapshot.StartTicks}
      if($snapshot.Pid -ne $state.Pid -or $snapshot.StartTicks -ne $state.StartTicks){throw 'DENIED'}
      $decision=& $classify $snapshot.Listeners $state.Pid $fields $integer
      if($decision -ceq 'DENIED'){throw 'DENIED'}
      if($decision -ceq 'BOUND'){$state.Bound=$true}
      $state.LastElapsed=[long]$snapshot.ElapsedMs
      return $true
    }catch{$state.Failed=$true;return $false}
  }.GetNewClosure()
  $finish={param([object]$snapshot)
    if($state.Failed -or $state.Finished){return $false};$state.Finished=$true
    try{
      if(-not (& $fields $snapshot @('Pid','StartTicks','ElapsedMs','ProcessAbsent','Listeners'))){throw 'DENIED'}
      foreach($key in @('Pid','StartTicks','ElapsedMs')){if(-not (& $integer $snapshot.$key)){throw 'DENIED'}}
      if(-not $state.Bound -or $snapshot.Pid -ne $state.Pid -or $snapshot.StartTicks -ne $state.StartTicks -or
        $snapshot.ElapsedMs -lt $state.LastElapsed -or $snapshot.ElapsedMs -ge 75000 -or
        $snapshot.ProcessAbsent -isnot [bool] -or -not $snapshot.ProcessAbsent -or $snapshot.Listeners -isnot [array] -or
        (& $classify $snapshot.Listeners $state.Pid $fields $integer) -cne 'ABSENT'){throw 'DENIED'}
      return $true
    }catch{$state.Failed=$true;return $false}
  }.GetNewClosure()
  return [pscustomobject]@{Observe=$observe;Finish=$finish}
}
