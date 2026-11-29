# Fake snapshot models only. No OS queries or old runtime helper invocation.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../tools/package8-loopback-observation.ps1')
function Assert-Model([bool]$condition){if(-not $condition){throw 'OBSERVATION_MODEL_ASSERTION'}}
function Row([int]$owner=123,[int]$port=41937,[string]$address='127.0.0.1'){
  [pscustomobject]@{LocalAddress=$address;LocalPort=$port;OwningProcess=$owner}
}
function Snapshot([long]$elapsed=0,[object[]]$listeners=@()){
  [pscustomobject]@{Pid=123;StartTicks=123456L;ElapsedMs=$elapsed;ExecutablePath='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe';Listeners=$listeners}
}
function Finish([long]$elapsed=10,[object[]]$listeners=@()){
  [pscustomobject]@{Pid=123;StartTicks=123456L;ElapsedMs=$elapsed;ProcessAbsent=$true;Listeners=$listeners}
}
# Method1: startup -> exact owned binding -> listener retired -> independent absence.
$m=New-PalLoopbackObservation;Assert-Model (& $m.Observe (Snapshot));Assert-Model (& $m.Observe (Snapshot 1 @((Row))))
Assert-Model (& $m.Observe (Snapshot 2));Assert-Model (& $m.Finish (Finish));Assert-Model (-not (& $m.Observe (Snapshot 11)))
Assert-Model (-not (& $m.Finish (Finish 12)))
# Method2: owner/address/extra-port/duplicate/malformed denial remains sticky.
foreach($rows in @(@((Row 999)),@((Row 123 41937 '0.0.0.0')),@((Row 123 41938)),@((Row),(Row)),@([pscustomobject]@{LocalPort=41937}))){
  $m=New-PalLoopbackObservation;Assert-Model (-not (& $m.Observe (Snapshot 0 $rows)))
  Assert-Model (-not (& $m.Observe (Snapshot 1 @((Row)))))
}
# Method3: PID reuse/path/clock/callback-property malformed snapshots fail closed.
foreach($kind in @('pid','ticks','path','clock','expiry','extra','getter')){
  $m=New-PalLoopbackObservation;Assert-Model (& $m.Observe (Snapshot 5 @((Row))))
  $s=Snapshot 6 @((Row))
  switch($kind){'pid'{$s.Pid=124};'ticks'{$s.StartTicks++};'path'{$s.ExecutablePath='other'};'clock'{$s.ElapsedMs=4};'expiry'{$s.ElapsedMs=75000};
    'extra'{$s|Add-Member NoteProperty Extra 'PRIVATE'};'getter'{$s.PSObject.Properties.Remove('Pid');$s|Add-Member ScriptProperty Pid {throw 'PRIVATE'}}}
  Assert-Model (-not (& $m.Observe $s));Assert-Model (-not (& $m.Finish (Finish)))
}
# Method4: no observed binding, lingering child/port, wrong identity, late finish.
foreach($kind in @('unbound','process','listener','identity','late')){
  $m=New-PalLoopbackObservation;$rows=@();if($kind -cne 'unbound'){$rows=@((Row))}
  Assert-Model (& $m.Observe (Snapshot 1 $rows));$f=Finish
  switch($kind){'process'{$f.ProcessAbsent=$false};'listener'{$f.Listeners=@((Row))};'identity'{$f.StartTicks++};'late'{$f.ElapsedMs=75000}}
  Assert-Model (-not (& $m.Finish $f))
}
Write-Output 'LOOPBACK_OBSERVATION_MODELS_PASS|4_METHODS|NO_OS_QUERIES'
