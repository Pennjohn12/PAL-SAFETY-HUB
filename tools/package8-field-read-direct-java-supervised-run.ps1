param([switch]$ApprovedDemoRun,[switch]$SupervisorSelfTest,[switch]$SubmissionMatrix,[switch]$HistoryMatrix,[switch]$ReviewerMatrix,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedDemoRun,$SupervisorSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or (@($HistoryMatrix,$SubmissionMatrix,$ReviewerMatrix).Where({$_}).Count -gt 1)){
  Write-Output 'P8_FIELD_SUPERVISOR_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB';$parent='C:\Users\JVPAN\AppData\Local\Temp'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$worker=Join-Path $repo 'tools\package8-field-read-direct-java-run.ps1'
$rootName=if($ReviewerMatrix){'pal-p8-incident-reviewer-supervisor-r01'}elseif($HistoryMatrix){'pal-p8-field-history-supervisor-r01'}elseif($SubmissionMatrix){'pal-p8-field-submission-supervisor-r02'}else{'pal-p8-field-read-direct-supervisor-r03'}
$root=Join-Path $parent $rootName
$control=Join-Path $parent 'pal-rules-affected-keys-r01.lock';$ports=@(8095,4415,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='BOOTSTRAP';$created=$false;$uncertain=$false;$safetyFailed=$false;$resultCode=1
try{
  $loader=Join-Path $repo 'tools\package8-field-read-transaction-run.ps1';$item=Get-Item -LiteralPath $loader -Force
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $loader -or $item.Length -ne 16163 -or
    (Get-Acl -LiteralPath $loader).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $currentSid -or
    (Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant() -cne 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($loader,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  $definition=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Import-ReviewedDefinitions'},$false))
  if($definition.Count -ne 1){throw 'HELPER_DEFINITION'};. ([scriptblock]::Create($definition[0].Extent.Text))
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-current-source-registry-validation.ps1') 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01' @(
    'Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants',
    'Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace') -StreamType
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1') 21128 '330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908' @(
    'Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')
  $stage='PINS';Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  Require-OwnedFile $worker 25817 'b213f0d39a101e37d851b5d70ae685bcf4a6fcb7dad81da27aa239d06c37e6c4'
  if($SupervisorSelfTest){
    $testParent=Join-Path $parent 'pal-p8-field-supervisor-selftests'
    if(Test-Path -LiteralPath $testParent){
      $testItem=Get-Item -LiteralPath $testParent -Force
      if(-not $testItem.PSIsContainer -or $testItem.LinkType -ne $null -or $testItem.FullName -cne $testParent){throw 'TEST_ROOT'}
      Require-ExactWorkspaceAcl $testParent
    }else{Initialize-SecureWorkspace $testParent}
    if(@([IO.Directory]::EnumerateDirectories($testParent)).Count -ge 50){throw 'TEST_COUNT'}
    $root=Join-Path $testParent ([guid]::NewGuid().ToString('N'))
  }
  $stage='ABSENCE';Require-Absent $control;Require-Absent $root
  if(-not $SupervisorSelfTest){
    $workerRoot=if($ReviewerMatrix){'pal-p8-incident-reviewer-direct-java-r01'}elseif($HistoryMatrix){'pal-p8-field-history-direct-java-r01'}elseif($SubmissionMatrix){'pal-p8-field-submission-direct-java-r02'}else{'pal-p8-field-read-direct-java-r03'}
    Require-Absent (Join-Path $parent $workerRoot)
  }
  $stage='WORKSPACE';Initialize-SecureWorkspace $root;$created=$true
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'PAL_P8_FIELD_SUPERVISOR_PID'=[string]$PID}
  if($SupervisorSelfTest){
    $stage='SUPERVISION_BINDING_TEST'
    $bindingArgs=@('-NoProfile','-File',$worker,'-ApprovedDemoRun','-CheckSupervisionOnly','-Executor','CONTROL_ROOM')
    if($SubmissionMatrix){$bindingArgs+='-SubmissionMatrix'}
    if($HistoryMatrix){$bindingArgs+='-HistoryMatrix'}
    if($ReviewerMatrix){$bindingArgs+='-ReviewerMatrix'}
    $binding=Invoke-Sdk14Process $hostFile $bindingArgs $root 'fixture-zero' 30000 1024 $environment
    if($binding.ExitCode -ne 0 -or $binding.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'fixture-zero.stdout')).Trim() -cne 'P8_FIELD_DIRECT_SUPERVISION_PASS'){throw 'WORKER_EVIDENCE'}
  }
  $mode=if($SupervisorSelfTest){'-ReadOnlyPreflight'}else{'-ApprovedDemoRun'}
  $bound=if($SupervisorSelfTest){30000}else{180000}
  $stage='WORKER'
  # The existing exact PID-tree watchdog covers worker, Java and Node together
  # continuously, including while the worker waits on the transaction test.
  $workerArgs=@('-NoProfile','-File',$worker,$mode,'-Executor','CONTROL_ROOM')
  if($SubmissionMatrix){$workerArgs+='-SubmissionMatrix'}
  if($HistoryMatrix){$workerArgs+='-HistoryMatrix'}
  if($ReviewerMatrix){$workerArgs+='-ReviewerMatrix'}
  $result=Invoke-Sdk14Process $hostFile $workerArgs $root 'emulator' $bound 2097152 $environment
  if($result.ExitCode -eq 97){$uncertain=$true;throw 'WORKER_SAFETY_FAILED'}
  if($result.ExitCode -ne 0){throw 'WORKER_NONZERO'}
  $expected=if($SupervisorSelfTest){'P8_FIELD_DIRECT_READONLY_PREFLIGHT_PASS'}else{'P8_FIELD_DIRECT_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
  if($result.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'emulator.stdout')).Trim() -cne $expected){throw 'WORKER_EVIDENCE'}
  $resultCode=0
}catch{
  if($_.Exception.Message -in @('WORKER_SAFETY_FAILED','PROCESS_TIMEOUT','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  $reason=if($_.Exception.Message -cin @('WORKER_NONZERO','WORKER_EVIDENCE','WORKER_SAFETY_FAILED','PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP',
    'PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','FILE_PROVENANCE','HELPER_PIN','HELPER_PARSE','HELPER_DEFINITION')){$_.Exception.Message}else{'UNKNOWN'}
  Write-Output ('P8_FIELD_SUPERVISOR_REASON='+$reason);Write-Output ('P8_FIELD_SUPERVISOR_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($created){
    try{
      $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -in $ports})
      if($rows.Count -or (Test-Path -LiteralPath $control)){$safetyFailed=$true}
    }catch{$safetyFailed=$true}
  }
}
if($uncertain -or $safetyFailed){Write-Output 'P8_FIELD_SUPERVISOR_FAIL|FINAL_SAFETY_CHECK|EVIDENCE_AND_LOCK_PRESERVED';exit 97}
if($resultCode -eq 0){
  if($SupervisorSelfTest){Write-Output 'P8_FIELD_SUPERVISOR_SELFTEST_PASS|EVIDENCE_PRESERVED'}
  else{Write-Output 'P8_FIELD_SUPERVISOR_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
}
exit $resultCode
