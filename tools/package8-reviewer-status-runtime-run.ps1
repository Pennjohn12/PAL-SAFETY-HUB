param([switch]$ApprovedReviewerStatusRuntimeRun,[switch]$PreparationSelfTest,[switch]$Worker,[switch]$CheckSupervisionOnly,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedReviewerStatusRuntimeRun,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or
  ($Worker -and -not $ApprovedReviewerStatusRuntimeRun) -or ($CheckSupervisionOnly -and -not $Worker)){
  Write-Output 'P8_REVIEWER_STATUS_RUNTIME_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($Worker){
  $supervised=$false
  try{
    $text=[Environment]::GetEnvironmentVariable('PAL_REVIEWER_STATUS_RUNTIME_SUPERVISOR_PID')
    if($text -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
      $owner=Get-CimInstance Win32_Process -Filter ('ProcessId='+$text) -ErrorAction Stop
      $supervised=$null -ne $owner -and $self.ParentProcessId -eq [long]$text -and
        $owner.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $owner.CommandLine -like '*package8-reviewer-status-runtime-run.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P8_REVIEWER_STATUS_RUNTIME_STOP|SUPERVISOR_REQUIRED';exit 1}
  if($CheckSupervisionOnly){Write-Output 'P8_REVIEWER_STATUS_RUNTIME_SUPERVISION_PASS';exit 0}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB';$parent='C:\Users\JVPAN\AppData\Local\Temp'
$root=Join-Path $parent 'pal-p8-reviewer-status-runtime-r01';$outerRoot=Join-Path $parent 'pal-p8-reviewer-status-runtime-supervisor-r01'
$control=Join-Path $parent 'pal-rules-affected-keys-r01.lock';$sdk=Join-Path $parent 'pal-p8-script-policy-3139c79-r03\candidate'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified';$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$project='demo-pal-package8-field-read-transactions';$ports=@(8095,4415,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$service=$null;$created=$false;$uncertain=$false;$code=1
function Require-ReviewerStatusRuntimeSources {
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json') 17785 'b199d27fb414788dd217c415e6ecd22c28a47880f4a26091410129aeb5f9c754'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-reviewer-status-runtime.emulator.test.mjs') 16574 '235232183c9e5115e7012771fa75aaa818e90b414eae1873432f6c2f456e1a59'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\history-catalog-fixture-contract.mjs') 1205 '35d9e5e8089e4e8a541acdadf8de53505faa857d99cd6933faab3cebeb255f7d'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\reviewer-status-runtime-fixture.mjs') 3087 '97b3e1f279987d3cbc3d8198609a0c995309daef826595f69e56ebb8eb4a3ec9'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\connected-submission-fixture.mjs') 1714 '8b9c145ee59ab58cef52ef93ae824fa55bab5ff60cb043a727cb04399e4d2922'
  Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  $manifest=Get-Content -LiteralPath (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json') -Raw|ConvertFrom-Json
  if($manifest.files.Count -ne 47 -or $manifest.canonicalFiles -ne 29 -or $manifest.callableNames.Count -ne 11){throw 'SOURCE_MANIFEST'}
  foreach($row in $manifest.files){
    if($row.source -ceq 'generated-candidate-entry'){continue}
    if($row.source -cnotmatch '^(functions|functions-employee-link)/[^/\\:]+$' -or $row.sourceSha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'SOURCE_MANIFEST'}
    $file=Join-Path $repo $row.source;$item=Get-Item -LiteralPath $file -Force
    if($item.Length -gt 262144){throw 'SOURCE_SIZE'}
    Require-OwnedFile $file $item.Length $row.sourceSha256
  }
}
function Get-ReviewerStatusRuntimeEvidence([string]$stdout,[string]$stderr,[int]$exitCode){
  $bad=[pscustomobject]@{Pass=$false;Phase='EVIDENCE_INVALID';Primary='NOT_OBSERVED'}
  if($stdout.Length -gt 2097152 -or $stderr.Length -gt 2097152 -or $stderr.Contains('P8_REVIEWER_STATUS_RUNTIME_')){return $bad}
  $expected=@('GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','INVALID_DENIALS_PASS','FINAL_PASS','INCIDENT_PASS','CATALOG_PASS',
    'STATUS_DENIALS_PASS','STATUS_ABSENT_PASS','STATUS_ACTIVE_CAS_PASS','STATUS_REVOKED_PASS','STATUS_SESSION_DENIAL_PASS','REVOKED_SESSION_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')|ForEach-Object{'# P8_REVIEWER_STATUS_RUNTIME_'+$_}
  $lines=@($stdout.Replace("`r`n","`n").Split("`n"));$observed=@($lines|Where-Object{$_.Contains('P8_REVIEWER_STATUS_RUNTIME_')})
  $primary='NOT_OBSERVED';$primaryRows=@($lines|Where-Object{$_.Contains('P8_REVIEWER_STATUS_PRIMARY_FAILURE=')})
  if($primaryRows.Count -gt 1 -or $stderr.Contains('P8_REVIEWER_STATUS_PRIMARY_FAILURE=')){return $bad}
  if($primaryRows.Count -eq 1){
    if($primaryRows[0] -cmatch '^# P8_REVIEWER_STATUS_PRIMARY_FAILURE=(UNAUTHENTICATED|FAILED_PRECONDITION|PERMISSION_DENIED|ASSERTION|OTHER)$'){$primary=$Matches[1]}else{return $bad}
  }
  # An expected failure can jump to finally/cleanup before later pass markers.
  # Keep its independently validated fixed primary label even when marker
  # ordering invalidates overall evidence. Never accept a partial run as PASS.
  $bad.Primary=$primary
  if($observed.Count -gt $expected.Count){return $bad}
  for($i=0;$i -lt $observed.Count;$i++){if($observed[$i] -cne $expected[$i]){return $bad}}
  $phase=if($observed.Count){$observed[-1].Substring(2)}else{'NOT_OBSERVED'}
  $pass=$exitCode -eq 0 -and $observed.Count -eq $expected.Count -and $primary -ceq 'NOT_OBSERVED'
  foreach($pair in @(@('tests',1),@('pass',1),@('fail',0),@('cancelled',0),@('skipped',0),@('todo',0))){
    $rows=@($lines|Where-Object{$_.StartsWith('# '+$pair[0]+' ')})
    if($rows.Count -ne 1 -or $rows[0] -cne ('# '+$pair[0]+' '+$pair[1])){$pass=$false}
  }
  $ok=@($lines|Where-Object{$_ -cmatch '^ok [0-9]+ - '})
  if($ok.Count -ne 1 -or $ok[0] -cne 'ok 1 - connected reviewer status audits CAS grants revocation and submission history' -or
    @($lines|Where-Object{$_ -cmatch '^(not ok |Bail out!)'}).Count){$pass=$false}
  return [pscustomobject]@{Pass=[bool]$pass;Phase=$phase;Primary=$primary}
}
try{
  # Import reviewed definitions only. No historical runner main is executed.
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
  $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1') 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8' @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')
  Import-ReviewedDefinitions $loader 16163 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8' @('Require-FieldReadSdk','Require-FieldReadPortsClear')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-field-read-direct-java-run.ps1') 25817 'b213f0d39a101e37d851b5d70ae685bcf4a6fcb7dad81da27aa239d06c37e6c4' @(
    'Get-DirectJavaArguments','Require-DirectJavaTools','Get-DirectJavaListenerReason','Require-OnlyOwnedJavaListeners','Require-DirectJavaStoppedListeners')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-owned-local-service.ps1') 3885 '8a3036d163d1b7b3792500a981a0fce8fa9adc16bbaa530d6306a6804d1e47c9' @('Start-OwnedLocalService','Stop-OwnedLocalService','Wait-OwnedLoopbackService')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1') 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78' @('New-RulesAffectedKeysRunLock','Remove-OwnedRulesAffectedKeysRunLock')
  $stage='PREFLIGHT';Require-ReviewerStatusRuntimeSources;Require-FieldReadSdk;Require-DirectJavaTools;Require-FieldReadPortsClear
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  Require-Absent $root;Require-Absent $control
  if($Worker){Require-ExactWorkspaceAcl $outerRoot}else{Require-Absent $outerRoot}
  if($PreparationSelfTest){Write-Output 'P8_REVIEWER_STATUS_RUNTIME_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION';exit 0}
  if(-not $Worker){
    $stage='SUPERVISOR';Initialize-SecureWorkspace $outerRoot;$created=$true
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $outerRoot $name)|Out-Null}
    $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $outerRoot 'home');'USERPROFILE'=(Join-Path $outerRoot 'home');'TEMP'=(Join-Path $outerRoot 'temp');'TMP'=(Join-Path $outerRoot 'temp');
      'APPDATA'=(Join-Path $outerRoot 'appdata');'LOCALAPPDATA'=(Join-Path $outerRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $outerRoot 'home');
      'PAL_REVIEWER_STATUS_RUNTIME_SUPERVISOR_PID'=[string]$PID}
    $r=Invoke-Sdk14Process $hostFile @('-NoProfile','-File',$PSCommandPath,'-ApprovedReviewerStatusRuntimeRun','-Worker','-Executor','CONTROL_ROOM') $outerRoot 'emulator' 180000 2097152 $environment
    if($r.ExitCode -eq 97){$uncertain=$true;throw 'WORKER_UNCERTAIN'}
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $outerRoot 'emulator.stdout')).Trim() -cne
      'P8_REVIEWER_STATUS_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'){throw 'WORKER_FAILED'}
    $code=0
  }else{
    $stage='LOCK';$lock=New-RulesAffectedKeysRunLock $control $parent;Require-FieldReadPortsClear
    Initialize-SecureWorkspace $root;$created=$true
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
    $copy=Join-Path $root 'firestore.jar';Copy-Item -LiteralPath $jar -Destination $copy
    $rules=Join-Path $root 'firestore.rules';Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination $rules
    Require-OwnedFile $copy 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    Require-OwnedFile $rules 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
    $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'CI'='1';'PATH'=((Split-Path $java -Parent)+';'+(Split-Path $node -Parent));
      'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
      'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
      'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);'GCLOUD_PROJECT'=$project;'GOOGLE_CLOUD_PROJECT'=$project;
      'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8095';'PAL_APPROVED_REVIEWER_STATUS_RUNTIME'='CONTROL_ROOM_ONE_RUN'}
    $stage='JAVA_START';Require-DirectJavaTools
    $service=Start-OwnedLocalService $java (Get-DirectJavaArguments $copy $rules) $root (Join-Path $root 'java.stdout') (Join-Path $root 'java.stderr') $environment
    $stage='JAVA_READY';Wait-OwnedLoopbackService $service 8095;Require-OnlyOwnedJavaListeners $service
    [IO.File]::WriteAllText((Join-Path $root 'listener-binding.json'),([ordered]@{javaPid=$service.Process.Id;internalPort=$service.InternalPort;fixedPorts=@(8095,9150,8285)}|ConvertTo-Json -Compress))
    $stage='MATRIX';Require-ReviewerStatusRuntimeSources;Require-FieldReadSdk
    $entry=Join-Path $repo 'tests\security-emulator\package8-reviewer-status-runtime.emulator.test.mjs'
    $r=Invoke-Sdk14Process $node @('--test','--test-reporter=tap','--test-concurrency=1',$entry) $root 'emulator' 90000 2097152 $environment
    if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'};Require-OnlyOwnedJavaListeners $service
    $value=Get-ReviewerStatusRuntimeEvidence ([IO.File]::ReadAllText((Join-Path $root 'emulator.stdout'))) ([IO.File]::ReadAllText((Join-Path $root 'emulator.stderr'))) $r.ExitCode
    if($value.Primary -cne 'NOT_OBSERVED'){Write-Output ('P8_REVIEWER_STATUS_RUNTIME_PRIMARY_FAILURE='+$value.Primary)}
    if(-not $value.Pass){Write-Output ('P8_REVIEWER_STATUS_RUNTIME_PHASE='+$value.Phase);throw 'MATRIX_EVIDENCE'}
    $stage='POSTFLIGHT';Require-ReviewerStatusRuntimeSources;Require-FieldReadSdk;$code=0
  }
}catch{
  if($_.Exception.Message -cin @('WORKER_UNCERTAIN','PROCESS_TIMEOUT','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','SERVICE_TERMINATION_UNCERTAIN')){$uncertain=$true}
  Write-Output ('P8_REVIEWER_STATUS_RUNTIME_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($null -ne $service){try{
    $ownedPid=$service.Process.Id;$internalPort=if($null -ne $service.PSObject.Properties['InternalPort']){$service.InternalPort}else{0}
    Stop-OwnedLocalService $service;Require-DirectJavaStoppedListeners $ownedPid $internalPort
  }catch{$uncertain=$true}}
  if($created){try{Require-FieldReadPortsClear;Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'}catch{$uncertain=$true}}
  if($null -ne $lock){if($uncertain){$lock.Stream.Dispose()}else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$uncertain=$true}}}
  if(-not $Worker -and $created -and (Test-Path -LiteralPath $control)){$uncertain=$true}
}
if($uncertain){Write-Output 'P8_REVIEWER_STATUS_RUNTIME_SAFETY_UNCERTAIN|LOCK_AND_EVIDENCE_PRESERVED';exit 97}
if($code -eq 0){
  if($Worker){Write-Output 'P8_REVIEWER_STATUS_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
  else{Write-Output 'P8_REVIEWER_STATUS_RUNTIME_SUPERVISED_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
}
exit $code
