param([switch]$ApprovedP6RulesRun,[switch]$PreparationSelfTest,[switch]$Worker,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedP6RulesRun,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or ($Worker -and -not $ApprovedP6RulesRun)){
  Write-Output 'P6_SENSITIVE_RULES_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($Worker){
  $supervised=$false
  try{
    $text=[Environment]::GetEnvironmentVariable('PAL_P6_RULES_SUPERVISOR_PID')
    if($text -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID)
      $parentProcess=Get-CimInstance Win32_Process -Filter ('ProcessId='+$text)
      $supervised=$null -ne $parentProcess -and $self.ParentProcessId -eq [long]$text -and
        $parentProcess.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $parentProcess.CommandLine -like '*package6-sensitive-rules-run.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P6_SENSITIVE_RULES_STOP|SUPERVISOR_REQUIRED';exit 1}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB';$tempParent='C:\Users\JVPAN\AppData\Local\Temp'
$root=Join-Path $tempParent 'pal-p6-sensitive-rules-runtime-r01'
$outerRoot=Join-Path $tempParent 'pal-p6-sensitive-rules-supervisor-r01'
$retained=Join-Path $tempParent 'pal-p8-browser-grpc-probe-r01'
$control=Join-Path $tempParent 'pal-rules-affected-keys-r01.lock'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$ports=@(8096,4416,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$service=$null;$created=$false;$uncertain=$false;$code=1
function Require-BrowserPortsClear {
  if(@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -in $ports}).Count){throw 'PORTS_NOT_CLEAR'}
}
function Get-BrowserListenerReason([object[]]$rows,[long]$owner,[int]$internal=0){
  if($owner -le 0 -or $null -eq $rows -or $internal -lt 0 -or $internal -gt 65535 -or $internal -in @(8096,4416,9150,8285)){return 'MODEL'}
  $seen=@{};$extra=@()
  foreach($row in $rows){
    if($null -eq $row){return 'MODEL'}
    foreach($key in @('LocalPort','OwningProcess','LocalAddress')){if($null -eq $row.PSObject.Properties[$key]){return 'MODEL'}}
    if(($row.LocalPort -isnot [int] -and $row.LocalPort -isnot [uint16] -and $row.LocalPort -isnot [uint32]) -or
      ($row.OwningProcess -isnot [int] -and $row.OwningProcess -isnot [uint32] -and $row.OwningProcess -isnot [long]) -or
      $row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.OwningProcess -le 0 -or $row.LocalAddress -isnot [string]){return 'MODEL'}
    if($row.LocalPort -notin @(8096,4416,9150,8285) -and $row.OwningProcess -ne $owner){continue}
    if($row.OwningProcess -ne $owner){return 'OWNER'}
    if($row.LocalAddress -cne '127.0.0.1'){return 'ADDRESS'}
    if($row.LocalPort -eq 4416 -or $seen.ContainsKey([int]$row.LocalPort)){return 'PORT'}
    $seen[[int]$row.LocalPort]=$true
    if($row.LocalPort -notin @(8096,9150,8285)){$extra+=,$row}
  }
  if($extra.Count -ne 1 -or @(@(8096,9150,8285)|Where-Object{-not $seen.ContainsKey($_)}).Count){return 'PORT'}
  if($internal -ne 0 -and $extra[0].LocalPort -ne $internal){return 'INTERNAL_CHANGED'}
  return 'PASS'
}
function Require-BrowserJavaListeners([object]$state){
  $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
  $expected=if($null -ne $state.PSObject.Properties['InternalPort']){$state.InternalPort}else{0}
  if((Get-BrowserListenerReason $rows $state.Process.Id $expected) -cne 'PASS'){throw 'LISTENER_BINDING'}
  if($expected -eq 0){
    $extra=@($rows|Where-Object{$_.OwningProcess -eq $state.Process.Id -and $_.LocalPort -notin @(8096,9150,8285)})
    $state|Add-Member -NotePropertyName InternalPort -NotePropertyValue ([int]$extra[0].LocalPort)
  }
}
function Require-BrowserSources {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-smoke.mjs') 4078 '43163c233c417d61b64b16ab7c4ac9d286b26d77d8eabfaa1b0b5c8af08b8f7a'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-linked-field-browser-matrix.mjs') 10138 '508dec6eb5fbfef06a2adc9a0bd8bfe24ec47312260a67266f633d59c810d53a'
  Require-OwnedFile (Join-Path $repo 'tools\package6-sensitive-rules-evidence.mjs') 2489 'c75dd1a797ed6137837829529cbe24231f2d685aba84ea0285859785c13c448d'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package6-sensitive-separation-rules.emulator.test.mjs') 1034 '1f68844bf8b989c9d9c68893a85571e247edb51cc5d7adef467d3eae60e2c429'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package6-sensitive-separation-rules-matrix.mjs') 7665 '70297b72da3c27b8d3b3f21368c37a6d6d7349cade75c4f38e719061380b73f1'
  Require-OwnedFile (Join-Path $repo 'tests\rules-affected-keys-fixture-ownership.mjs') 1063 '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
  Require-OwnedFile (Join-Path $repo 'tools\package6-sensitive-separation-candidate.mjs') 10681 'baab0dfcc2042fd06d96f83a6b58b6114406265e5697b904b4df0fc4117a7301'
  Require-OwnedFile (Join-Path $repo 'tools\package8-legacy-incident-candidate.mjs') 6140 'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a'
  Require-OwnedFile (Join-Path $repo 'functions\index.js') 81155 '0aabe315abbcb65be88dd2ec5917ea94aa694a64f99d38dbe47c0dd13f5d5ad5'
  Require-OwnedFile (Join-Path $repo 'firestore.linked-field.candidate.rules') 15436 '54a19796b918d1037da131add0d521168d1251ced9a55b2f175849ef1b00312c'
  Require-OwnedFile (Join-Path $repo 'assets\js\legacy-field-form-boundary.js') 1357 '74144bc8db04a3a5f586f48a934b6abd88ec818ddabb4f32d7e7a45c7eb3839b'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-ordinary-projection.js') 3103 '7732ed9531d2affea959f3494a36c441947de6c865e615a1235d226df7b64cca'
  Require-OwnedFile (Join-Path $repo 'functions\ordinary-field-history.js') 11730 '2c6b14e0fe35331109dca42596a1831006285ac00549df21ce037512936e17e7'
  Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  Require-OwnedFile (Join-Path $repo 'storage.rules') 5217 '997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730'
  Require-ExactWorkspaceAcl $retained
}

try{
  $loader=Join-Path $repo 'tools\package8-field-read-transaction-run.ps1';$item=Get-Item -LiteralPath $loader -Force
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $loader -or $item.Length -ne 16163 -or
    (Get-Acl -LiteralPath $loader).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $currentSid -or
    (Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant() -cne 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($loader,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  $definitions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Import-ReviewedDefinitions'},$false))
  if($definitions.Count -ne 1){throw 'HELPER_DEFINITION'};. ([scriptblock]::Create($definitions[0].Extent.Text))
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-current-source-registry-validation.ps1') 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01' @(
    'Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants',
    'Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace') -StreamType
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1') 21128 '330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908' @(
    'Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')
  $stage='PINS';Require-BrowserSources
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  Require-Absent $root;Require-Absent $control;Require-BrowserPortsClear
  if($PreparationSelfTest){Require-Absent $outerRoot;Write-Output 'P6_SENSITIVE_RULES_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION';exit 0}
  if(-not $Worker){
    $stage='SUPERVISOR';Require-Absent $outerRoot;Initialize-SecureWorkspace $outerRoot;$created=$true
    $attempt=[IO.File]::Open((Join-Path $outerRoot 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$attempt.WriteByte(1);$attempt.Flush($true)}finally{$attempt.Dispose()}
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $outerRoot $name)|Out-Null}
    $envOuter=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $outerRoot 'home');'USERPROFILE'=(Join-Path $outerRoot 'home');'TEMP'=(Join-Path $outerRoot 'temp');'TMP'=(Join-Path $outerRoot 'temp');
      'APPDATA'=(Join-Path $outerRoot 'appdata');'LOCALAPPDATA'=(Join-Path $outerRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $outerRoot 'home');
      'PAL_P6_RULES_SUPERVISOR_PID'=[string]$PID}
    $r=Invoke-Sdk14Process $hostFile @('-NoProfile','-File',(Join-Path $repo 'tools\package6-sensitive-rules-run.ps1'),'-ApprovedP6RulesRun','-Worker','-Executor','CONTROL_ROOM') $outerRoot 'emulator' 180000 2097152 $envOuter
    if($r.ExitCode -eq 97){$uncertain=$true;throw 'WORKER_UNCERTAIN'}
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $outerRoot 'emulator.stdout')).Trim() -cne
      'P6_SENSITIVE_RULES_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'){throw 'WORKER_FAILED'}
    $code=0
  }else{
    $stage='JAVA_PINS'
    Import-ReviewedDefinitions (Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1') 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8' @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')
    $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
    Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-owned-local-service.ps1') 3885 '8a3036d163d1b7b3792500a981a0fce8fa9adc16bbaa530d6306a6804d1e47c9' @('Start-OwnedLocalService','Stop-OwnedLocalService')
    Import-ReviewedDefinitions (Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1') 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78' @('New-RulesAffectedKeysRunLock','Remove-OwnedRulesAffectedKeysRunLock')
    Require-OwnedFile $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
    Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    Require-OwnedFile (Join-Path $jdk 'receipt.json') 406 'b6787bbfc620fffc281db990da2579249c2d6e5ea80f85ddca7ae0faf676a472'
    Require-ExactWorkspaceAcl $jdk
    Require-TrustedAcl 'WORKSPACE' $jdk;Require-TrustedAcl 'JDK_ROOT' (Join-Path $jdk 'jdk-21.0.12.1+1')
    Require-TrustedAcl 'BIN' (Split-Path $java -Parent);Require-TrustedAcl 'JAVA' $java
    $stage='LOCK';$lock=New-RulesAffectedKeysRunLock $control $tempParent
    Require-BrowserPortsClear;Require-Absent $root
    Initialize-SecureWorkspace $root;$created=$true
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
    $copy=Join-Path $root 'firestore.jar';Copy-Item -LiteralPath $jar -Destination $copy
    $rules=Join-Path $root 'firestore.rules';Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination $rules
    Require-OwnedFile $copy 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    Require-OwnedFile $rules 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
    $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'CI'='1';'PATH'=((Split-Path $java -Parent)+';'+(Split-Path $node -Parent));
      'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
      'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
      'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);'GCLOUD_PROJECT'='demo-pal-package6-sensitive-separation';
      'GOOGLE_CLOUD_PROJECT'='demo-pal-package6-sensitive-separation';'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8096';'PAL_APPROVED_P6_RULES'='CONTROL_ROOM_ONE_RUN'}
    $argsJava=@('-Duser.language=en',('-Duser.home='+(Join-Path $root 'home')),('-Djava.io.tmpdir='+(Join-Path $root 'temp')),
      '-jar',$copy,'--host','127.0.0.1','--port','8096','--webchannel_port','8285','--websocket_port','9150',
      '--rules',$rules,'--project_id','demo-pal-package6-sensitive-separation','--single_project_mode','true')
    $stage='JAVA_START';$service=Start-OwnedLocalService $java $argsJava $root (Join-Path $root 'java.stdout') (Join-Path $root 'java.stderr') $environment
    $stage='JAVA_READY';$watch=[Diagnostics.Stopwatch]::StartNew();$ready=$false
    while($watch.ElapsedMilliseconds -lt 45000){
      if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'}
      if($service.OutBound.Exceeded -or $service.ErrBound.Exceeded){throw 'SERVICE_OUTPUT_CAP'}
      Update-TrackedDescendants $service.Tracked
      $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
      $listenerReason=Get-BrowserListenerReason $rows $service.Process.Id
      if($listenerReason -ceq 'PASS'){Require-BrowserJavaListeners $service;$ready=$true;break}
      if($listenerReason -cne 'PORT'){throw 'LISTENER_BINDING'}
      Start-Sleep -Milliseconds 100
    }
    if(-not $ready){throw 'SERVICE_READY_TIMEOUT'}
    [IO.File]::WriteAllText((Join-Path $root 'listener-binding.json'),([ordered]@{javaPid=$service.Process.Id;internalPort=$service.InternalPort;fixedPorts=@(8096,9150,8285)}|ConvertTo-Json -Compress))
    $stage='MATRIX';Require-BrowserSources
    $entry=Join-Path $repo 'tests\security-emulator\package6-sensitive-separation-rules.emulator.test.mjs'
    $testResult=Invoke-Sdk14Process $node @('--test','--test-reporter=tap','--test-concurrency=1',$entry) $root 'emulator' 90000 2097152 $environment
    if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'};Require-BrowserJavaListeners $service
    $stage='EVIDENCE'
    $classifier=Join-Path $repo 'tools\package6-sensitive-rules-evidence.mjs'
    $classified=Invoke-Sdk14Process $node @($classifier,'--approved-local-evidence',[string]$testResult.ExitCode) $root 'offline' 15000 4096 $environment
    if($classified.ExitCode -ne 0 -or $classified.StderrLength -ne 0){throw 'CLASSIFIER_FAILED'}
    $value=[IO.File]::ReadAllText((Join-Path $root 'offline.stdout'))|ConvertFrom-Json
    if((@($value.PSObject.Properties.Name|Sort-Object)-join '|') -cne 'pass|phase' -or $value.pass -isnot [bool] -or $value.phase -isnot [string]){throw 'CLASSIFIER_FAILED'}
    $phases=@('NOT_OBSERVED','EVIDENCE_INVALID','P6_RULES_GUARD_PASS','P6_RULES_SEEDED','P6_RULES_ANONYMOUS_PASS','P6_RULES_EMPLOYEE_PASS','P6_RULES_FOREMAN_PASS','P6_RULES_OFFICE_PASS','P6_RULES_REVIEWER_PASS','P6_RULES_ADMIN_PASS','P6_RULES_MATRIX_PASS','P6_RULES_FIXTURE_CLEANUP_PASS')
    if($value.phase -cnotin $phases){throw 'CLASSIFIER_FAILED'}
    if(-not $value.pass){Write-Output ('P6_SENSITIVE_RULES_PHASE='+$value.phase);throw 'MATRIX_EVIDENCE'}
    if($value.phase -cne 'P6_RULES_FIXTURE_CLEANUP_PASS' -or $testResult.ExitCode -ne 0){throw 'MATRIX_EVIDENCE'}
    $stage='POSTFLIGHT';Require-BrowserSources
    Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    $code=0
  }
}catch{
  if($_.Exception.Message -cin @('WORKER_UNCERTAIN','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','SERVICE_TERMINATION_UNCERTAIN')){$uncertain=$true}
  Write-Output ('P6_SENSITIVE_RULES_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($null -ne $service){
    try{
      $ownedPid=$service.Process.Id
      $internalPort=if($null -ne $service.PSObject.Properties['InternalPort']){$service.InternalPort}else{0}
      Stop-OwnedLocalService $service
      if(@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.OwningProcess -eq $ownedPid -or ($internalPort -ne 0 -and $_.LocalPort -eq $internalPort)}).Count){throw 'SERVICE_TERMINATION_UNCERTAIN'}
    }catch{$uncertain=$true}
  }
  if($created){try{Require-BrowserPortsClear}catch{$uncertain=$true}}
  if($null -ne $lock){
    if($uncertain){$lock.Stream.Dispose()}else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $tempParent $currentSid}catch{$uncertain=$true}}
  }
  if(-not $Worker -and $created -and (Test-Path -LiteralPath $control)){$uncertain=$true}
}
if($uncertain){Write-Output 'P6_SENSITIVE_RULES_SAFETY_UNCERTAIN|LOCK_AND_EVIDENCE_PRESERVED';exit 97}
if($code -eq 0){
  if($Worker){Write-Output 'P6_SENSITIVE_RULES_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
  else{Write-Output 'P6_SENSITIVE_RULES_SUPERVISED_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
}
exit $code
