# Definitions only. Preserve the original process rejection/termination policy.
# Observe the EXACT remaining set before its reviewed forced-stop branch; emit
# fixed counts only, never PIDs, commands, names, environment or exception text.
function Get-ReconciliationDescendantObservation([int[]]$remaining){
  if($remaining.Count -lt 1 -or @($remaining|Where-Object{$_ -le 0}).Count -or
    @($remaining|Sort-Object -Unique).Count -ne $remaining.Count){throw 'PROCESS_DIAGNOSTIC_INPUT'}
  $live=0;$exited=0;$absent=0;$unavailable=0
  foreach($trackedId in $remaining){
    $observed=$null
    try{
      $observed=Get-Process -Id $trackedId -ErrorAction Stop
      if($null -eq $observed -or $observed.Id -ne $trackedId){throw 'PROCESS_DIAGNOSTIC_IDENTITY'}
      $state=$observed.HasExited
      if($state -isnot [bool]){throw 'PROCESS_DIAGNOSTIC_STATE'}
      if($state){$exited++}else{$live++}
    }catch{
      if($_.FullyQualifiedErrorId -ceq 'NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.GetProcessCommand'){$absent++}else{$unavailable++}
    }finally{
      if($null -ne $observed){try{$observed.Dispose()}catch{}}
    }
  }
  [pscustomobject][ordered]@{schema='RECONCILIATION_DESCENDANT_OBSERVATION_V1';phase='BEFORE_REVIEWED_FORCED_STOP';
    trackedCount=$remaining.Count;liveCount=$live;exitedCount=$exited;absentCount=$absent;unavailableCount=$unavailable}
}
function Write-ReconciliationProcessObservation([int[]]$remaining,[string]$stdout){
  # The caller supplies its already secured stream path. CreateNew receipt
  # semantics refuse overwrite, including evidence from a consumed invocation.
  if([IO.Path]::GetFileName($stdout) -cne 'emulator.stdout'){throw 'PROCESS_DIAGNOSTIC_PATH'}
  $value=Get-ReconciliationDescendantObservation $remaining
  Write-Sdk14ProcessReceipt ($stdout+'.process-observation.json') $value
}
function Get-ReconciliationObservedProcessDefinition([string]$path){
  Require-OwnedFile $path 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01'
  $tokens=$null;$errors=$null
  $tree=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'PROCESS_DIAGNOSTIC_PARSE'}
  $found=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-BoundedCapped'},$false))
  if($found.Count -ne 1){throw 'PROCESS_DIAGNOSTIC_DEFINITION'}
  $body=$found[0].Extent.Text
  $needle='if($remaining.Count){Stop-ExactTree $process.Id $tracked;throw ''PROCESS_DESCENDANT_REMAINS''}'
  if($body.IndexOf($needle,[StringComparison]::Ordinal) -lt 0 -or
    $body.IndexOf($needle,[StringComparison]::Ordinal) -ne $body.LastIndexOf($needle,[StringComparison]::Ordinal)){throw 'PROCESS_DIAGNOSTIC_BINDING'}
  # One fixed insertion; every timeout/cap/descendant/stop/drain check remains.
  $body.Replace($needle,'if($remaining.Count){Write-ReconciliationProcessObservation $remaining $stdout;Stop-ExactTree $process.Id $tracked;throw ''PROCESS_DESCENDANT_REMAINS''}')
}
