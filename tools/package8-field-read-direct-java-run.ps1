param([switch]$ApprovedDemoRun,[switch]$ReadOnlyPreflight,[switch]$ServiceSelfTest,[switch]$CheckSupervisionOnly,[switch]$SubmissionMatrix,[switch]$HistoryMatrix,[switch]$ReviewerMatrix,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedDemoRun,$ReadOnlyPreflight,$ServiceSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or ($CheckSupervisionOnly -and -not $ApprovedDemoRun) -or (@($HistoryMatrix,$SubmissionMatrix,$ReviewerMatrix).Where({$_}).Count -gt 1)){
  Write-Output 'P8_FIELD_DIRECT_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($ApprovedDemoRun){
  # The outer reviewed watchdog owns the entire worker/Java/test PID tree.
  # Refuse a standalone worker execution that would lack that total bound.
  $supervised=$false
  try{
    $supervisorText=[Environment]::GetEnvironmentVariable('PAL_P8_FIELD_SUPERVISOR_PID')
    if($supervisorText -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
      $supervisor=Get-CimInstance Win32_Process -Filter ('ProcessId='+$supervisorText) -ErrorAction Stop
      $supervised=$null -ne $supervisor -and $self.ParentProcessId -eq [long]$supervisorText -and
        $supervisor.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $supervisor.CommandLine -like '*package8-field-read-direct-java-supervised-run.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P8_FIELD_DIRECT_STOP|SUPERVISOR_REQUIRED';exit 1}
  if($CheckSupervisionOnly){Write-Output 'P8_FIELD_DIRECT_SUPERVISION_PASS';exit 0}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$parent='C:\Users\JVPAN\AppData\Local\Temp'
$rootName=if($ReviewerMatrix){'pal-p8-incident-reviewer-direct-java-r01'}elseif($HistoryMatrix){'pal-p8-field-history-direct-java-r01'}elseif($SubmissionMatrix){'pal-p8-field-submission-direct-java-r02'}else{'pal-p8-field-read-direct-java-r03'}
$root=Join-Path $parent $rootName
$sdk=Join-Path $parent 'pal-p8-script-policy-3139c79-r03\candidate'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$project='demo-pal-package8-field-read-transactions';$ports=@(8095,4415,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='BOOTSTRAP';$service=$null;$lock=$null;$uncertain=$false;$safetyFailed=$false;$resultCode=1;$workspaceCreated=$false
function Get-DirectJavaArguments([string]$copy,[string]$rules){
  @('-Dgoogle.cloud_firestore.debug_log_level=FINE','-Duser.language=en',
    ('-Duser.home='+(Join-Path (Split-Path $copy -Parent) 'home')),
    ('-Djava.io.tmpdir='+(Join-Path (Split-Path $copy -Parent) 'temp')),'-jar',$copy,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8285','--websocket_port','9150',
    '--rules',$rules,'--project_id','demo-pal-package8-field-read-transactions','--single_project_mode','true')
}
function Get-DirectJavaFailureReason([string]$value){
  if($value -cin @('SERVICE_START_FAILED','SERVICE_READY_TIMEOUT','SERVICE_EARLY_EXIT','SERVICE_OUTPUT_CAP',
    'SERVICE_LISTENER_OWNER','SERVICE_LISTENER_SCOPE','SERVICE_LISTENER_PORT','SERVICE_LISTENER_ADDRESS',
    'SERVICE_LISTENER_MODEL','SERVICE_LISTENER_READ','SERVICE_INTERNAL_PORT_CHANGED','SERVICE_SCOPE','SERVICE_TERMINATION_UNCERTAIN',
    'PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED',
    'STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','MATRIX_EVIDENCE','NODE_VERSION',
    'FILE_PROVENANCE','WORKSPACE_ACL','PORTS_NOT_CLEAR','SDK_PREREQUISITE_MISSING','SDK_PREREQUISITE_VERSION')){return $value}
  return 'UNKNOWN'
}
function Require-DirectJavaTools {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
  Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Require-OwnedFile (Join-Path $jdk 'receipt.json') 406 'b6787bbfc620fffc281db990da2579249c2d6e5ea80f85ddca7ae0faf676a472'
  Require-ExactWorkspaceAcl $jdk
  Require-TrustedAcl 'WORKSPACE' $jdk;Require-TrustedAcl 'JDK_ROOT' (Join-Path $jdk 'jdk-21.0.12.1+1')
  Require-TrustedAcl 'BIN' (Split-Path $java -Parent);Require-TrustedAcl 'JAVA' $java
}
function Get-DirectJavaListenerReason([object[]]$rows,[long]$owner,[int]$expectedInternalPort=0){
  # Pure fixed-output classifier. Never return an address, PID, port or exception.
  if($owner -le 0 -or $null -eq $rows -or $expectedInternalPort -lt 0 -or $expectedInternalPort -gt 65535 -or $expectedInternalPort -in @(8095,4415,9150,8285)){return 'SERVICE_LISTENER_MODEL'}
  $seen=@{};$internal=@();$badPort=$false;$badOwner=$false;$badAddress=$false
  foreach($row in $rows){
    if($null -eq $row){return 'SERVICE_LISTENER_MODEL'}
    foreach($field in @('LocalPort','OwningProcess','LocalAddress')){
      if($null -eq $row.PSObject.Properties[$field]){return 'SERVICE_LISTENER_MODEL'}
    }
    if($row.LocalPort -isnot [int] -and $row.LocalPort -isnot [uint16] -and $row.LocalPort -isnot [uint32]){return 'SERVICE_LISTENER_MODEL'}
    if($row.OwningProcess -isnot [int] -and $row.OwningProcess -isnot [uint32] -and $row.OwningProcess -isnot [long]){return 'SERVICE_LISTENER_MODEL'}
    if($row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.OwningProcess -le 0 -or $row.LocalAddress -isnot [string]){return 'SERVICE_LISTENER_MODEL'}
    if($row.LocalPort -notin @(8095,4415,9150,8285) -and $row.OwningProcess -ne $owner){continue}
    if($row.LocalPort -eq 4415){$badPort=$true}
    elseif($row.LocalPort -notin @(8095,9150,8285)){$internal+=,$row}
    if($row.OwningProcess -ne $owner){$badOwner=$true}
    if($row.LocalAddress -cne '127.0.0.1'){$badAddress=$true}
    if($seen.ContainsKey([int]$row.LocalPort)){$badPort=$true}else{$seen[[int]$row.LocalPort]=$true}
  }
  if($badPort){return 'SERVICE_LISTENER_PORT'}
  if($badOwner){return 'SERVICE_LISTENER_OWNER'}
  if($badAddress){return 'SERVICE_LISTENER_ADDRESS'}
  if($internal.Count -ne 1 -or @(@(8095,9150,8285)|Where-Object{-not $seen.ContainsKey($_)}).Count){return 'SERVICE_LISTENER_PORT'}
  if($expectedInternalPort -ne 0 -and $internal[0].LocalPort -ne $expectedInternalPort){return 'SERVICE_INTERNAL_PORT_CHANGED'}
  return 'PASS'
}
function Require-OnlyOwnedJavaListeners([object]$state){
  try{$rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)}catch{throw 'SERVICE_LISTENER_READ'}
  $expected=if($null -ne $state.PSObject.Properties['InternalPort']){$state.InternalPort}else{0}
  $reason=Get-DirectJavaListenerReason $rows $state.Process.Id $expected
  if($reason -cne 'PASS'){throw $reason}
  if($expected -eq 0){
    $internal=@($rows|Where-Object{$_.OwningProcess -eq $state.Process.Id -and $_.LocalPort -notin @(8095,9150,8285)})
    $state|Add-Member -NotePropertyName InternalPort -NotePropertyValue ([int]$internal[0].LocalPort)
  }
}
function Require-DirectJavaStoppedListeners([long]$ownedPid,[int]$internalPort){
  try{
    if(@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.OwningProcess -eq $ownedPid -or ($internalPort -ne 0 -and $_.LocalPort -eq $internalPort)}).Count){throw 'SERVICE_TERMINATION_UNCERTAIN'}
  }catch{throw 'SERVICE_TERMINATION_UNCERTAIN'}
}
function Require-SubmissionSources {
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-snapshot-providers.js') 2142 'c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-production-read-binding.js') 1743 'b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-firestore-authorization.js') 2985 '0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-facts-reader.js') 7168 '0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8'
  Require-OwnedFile (Join-Path $repo 'functions\linked-identity-pair-projection.js') 3511 '227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-authorization.js') 2297 '1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-request-contract.js') 5159 '1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-payload.js') 4154 '66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-catalog.json') 34399 '2519926321780e1b35a9d491968a929195ac0ca847c740208fb9a40294f48b3a'
  Require-OwnedFile (Join-Path $repo 'functions\employee-link-policy.js') 18191 '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f'
  Require-OwnedFile (Join-Path $repo 'functions\linked-project-policy.js') 2804 'b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-binding.js') 1826 'a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-project-normalizer.js') 2213 'b0daa55e5a6b6500738f4a7aaf05262683a80ea521e41f0076cb6226b2b03b3e'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-transaction.js') 8936 '1d0dddb0ff5d49e8a2a5a3d2985311ffb88c9b4c174ee22cbb767faddbdbd666'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-production-binding.js') 3309 '1cf5554e1acd6d930651c40fc20a3dee8745a40d30d66cbfe373e3834c2b5148'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-completion-policy.js') 2417 '59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-field-submission-transactions.emulator.test.mjs') 12915 '935875917417d2fe93c9010097aae97db2c41d15f34bb9b97269eaba155d86f9'
}
function Test-SubmissionEvidence([string]$text,[int]$exitCode){
  if($exitCode -ne 0 -or $text -match '(?m)^not ok '){return $false}
  $name='atomic linked field submission uses actual Firestore creates, contention, replay and rollback'
  if(@([regex]::Matches($text,'(?m)^ok [0-9]+ - [^\r\n]+')).Count -ne 1 -or $text -notmatch ('(?m)^ok 1 - '+[regex]::Escape($name)+'\r?$')){return $false}
  foreach($pair in @(@('tests',1),@('pass',1),@('fail',0),@('cancelled',0),@('skipped',0),@('todo',0))){
    $matches=@([regex]::Matches($text,'(?m)^# '+$pair[0]+' [^\r\n]+'))
    if($matches.Count -ne 1 -or $matches[0].Value -cne ('# '+$pair[0]+' '+$pair[1])){return $false}
  }
  $matrix=@([regex]::Matches($text,'(?m)^# P8_FIELD_SUBMISSION_MATRIX_PASS\r?$'))
  $cleanup=@([regex]::Matches($text,'(?m)^# P8_FIELD_SUBMISSION_FIXTURE_CLEANUP_PASS\r?$'))
  $phaseCount=@([regex]::Matches($text,'(?m)^# P8_FIELD_SUBMISSION_[^\r\n]*')).Count
  return $phaseCount -eq 2 -and $matrix.Count -eq 1 -and $cleanup.Count -eq 1 -and $matrix[0].Index -lt $cleanup[0].Index
}
function Require-HistorySources {
  Require-SubmissionSources
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-policy.js') 7583 '871360ddd27d72f4891685e326a2aa2e976dc8756b0cfc5397807ccddf65a3ae'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-transaction.js') 5675 '05f074b228bf90d4f49dbeb1f36ed297548823163812c00ad84829acec1913db'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-record-receipts.js') 4540 '8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-field-history-transactions.emulator.test.mjs') 11839 '29a7900730aaebf958c05b997809fab21750ea6c17ff87ae10ab736e34d5da03'
}
function Test-HistoryEvidence([string]$text,[int]$exitCode){
  if($exitCode -ne 0 -or $text -match '(?m)^not ok '){return $false}
  $name='linked field history enforces reporter privacy, explicit reviewer decisions and fresh canonical reads'
  if(@([regex]::Matches($text,'(?m)^ok [0-9]+ - [^\r\n]+')).Count -ne 1 -or $text -notmatch ('(?m)^ok 1 - '+[regex]::Escape($name)+'\r?$')){return $false}
  foreach($pair in @(@('tests',1),@('pass',1),@('fail',0),@('cancelled',0),@('skipped',0),@('todo',0))){
    $matches=@([regex]::Matches($text,'(?m)^# '+$pair[0]+' [^\r\n]+'))
    if($matches.Count -ne 1 -or $matches[0].Value -cne ('# '+$pair[0]+' '+$pair[1])){return $false}
  }
  $matrix=@([regex]::Matches($text,'(?m)^# P8_FIELD_HISTORY_MATRIX_PASS\r?$'))
  $cleanup=@([regex]::Matches($text,'(?m)^# P8_FIELD_HISTORY_FIXTURE_CLEANUP_PASS\r?$'))
  $phaseCount=@([regex]::Matches($text,'(?m)^# P8_FIELD_[^\r\n]*')).Count
  return $phaseCount -eq 2 -and $matrix.Count -eq 1 -and $cleanup.Count -eq 1 -and $matrix[0].Index -lt $cleanup[0].Index
}
function Require-ReviewerSources {
  Require-HistorySources
  Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-access.js') 14540 '948204966703d9a34e1dfa21c43711e8959bebe359491d38ca96b536b6237a2a'
  Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-production-binding.js') 1720 '3de550530d8b83b36267805c77182351139639c8c5b9d2af5a9ace878da7ad98'
  Require-OwnedFile (Join-Path $repo 'functions-employee-link\privileged-auth-policy.js') 9185 '6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-incident-reviewer.emulator.test.mjs') 14725 '7cf6ceb77f7dcf5abc486d400de223cdd61f998510032d0dc8a8c4f7944fd9c5'
}
function Test-ReviewerEvidence([string]$text,[int]$exitCode){
  if($exitCode -ne 0 -or $text -match '(?m)^not ok '){return $false}
  $name='incident reviewer grants enforce fresh Admin MFA, atomic revocation and current history access'
  if(@([regex]::Matches($text,'(?m)^ok [0-9]+ - [^\r\n]+')).Count -ne 1 -or $text -notmatch ('(?m)^ok 1 - '+[regex]::Escape($name)+'\r?$')){return $false}
  foreach($pair in @(@('tests',1),@('pass',1),@('fail',0),@('cancelled',0),@('skipped',0),@('todo',0))){
    $matches=@([regex]::Matches($text,'(?m)^# '+$pair[0]+' [^\r\n]+'))
    if($matches.Count -ne 1 -or $matches[0].Value -cne ('# '+$pair[0]+' '+$pair[1])){return $false}
  }
  $matrix=@([regex]::Matches($text,'(?m)^# P8_INCIDENT_REVIEWER_MATRIX_PASS\r?$'))
  $cleanup=@([regex]::Matches($text,'(?m)^# P8_INCIDENT_REVIEWER_FIXTURE_CLEANUP_PASS\r?$'))
  $phaseCount=@([regex]::Matches($text,'(?m)^# P8_[^\r\n]*')).Count
  return $phaseCount -eq 2 -and $matrix.Count -eq 1 -and $cleanup.Count -eq 1 -and $matrix[0].Index -lt $cleanup[0].Index
}

try{
  # Definition-only bootstrap from the reviewed launcher. Its old main never runs.
  $loader=Join-Path $repo 'tools\package8-field-read-transaction-run.ps1';$item=Get-Item -LiteralPath $loader -Force
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $loader -or $item.Length -ne 16163 -or
    (Get-Acl -LiteralPath $loader).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $currentSid -or
    (Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant() -cne 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($loader,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  $definition=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Import-ReviewedDefinitions'},$false))
  if($definition.Count -ne 1){throw 'HELPER_DEFINITION'}
  . ([scriptblock]::Create($definition[0].Extent.Text))
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-current-source-registry-validation.ps1') 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01' @(
    'Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants',
    'Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace') -StreamType
  $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1') 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8' @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1') 21128 '330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908' @('Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')
  Import-ReviewedDefinitions $loader 16163 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8' @('Require-FieldReadSources','Require-FieldReadSdk','Require-FieldReadPortsClear','Test-FieldReadEvidence')
  $ownedHelper=Join-Path $repo 'tools\package8-owned-local-service.ps1'
  Require-OwnedFile $ownedHelper 3885 '8a3036d163d1b7b3792500a981a0fce8fa9adc16bbaa530d6306a6804d1e47c9'
  . $ownedHelper
  $lockHelper=Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1'
  Require-OwnedFile $lockHelper 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78';. $lockHelper
  $stage='NODE_PIN';Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  if($ServiceSelfTest){
    $stage='SERVICE_SELFTEST';$testParent=Join-Path $parent 'pal-p8-owned-service-selftests'
    if(Test-Path -LiteralPath $testParent){
      $testItem=Get-Item -LiteralPath $testParent -Force
      if(-not $testItem.PSIsContainer -or $testItem.LinkType -ne $null -or $testItem.FullName -cne $testParent){throw 'SERVICE_TEST_ROOT'}
      Require-ExactWorkspaceAcl $testParent
    }else{Initialize-SecureWorkspace $testParent}
    if(@([IO.Directory]::EnumerateDirectories($testParent)).Count -ge 50){throw 'SERVICE_TEST_COUNT'}
    $testRoot=Join-Path $testParent ([guid]::NewGuid().ToString('N'))
    Require-Absent $testRoot;Initialize-SecureWorkspace $testRoot
    $envTest=@{'SystemRoot'=$env:SystemRoot;'PATH'=(Split-Path $node -Parent)}
    $fixture='process.stdout.write("P8_SERVICE_FIXTURE_OUT");process.stderr.write("P8_SERVICE_FIXTURE_ERR");setInterval(()=>{},1000)'
    $testService=Start-OwnedLocalService $node @('-e',$fixture) $testRoot (Join-Path $testRoot 'fixture.stdout') (Join-Path $testRoot 'fixture.stderr') $envTest
    $fixturePid=$testService.Process.Id;Start-Sleep -Milliseconds 300
    Stop-OwnedLocalService $testService
    if(Get-Process -Id $fixturePid -ErrorAction SilentlyContinue){throw 'SERVICE_FIXTURE_REMAINS'}
    if([IO.File]::ReadAllText((Join-Path $testRoot 'fixture.stdout')) -cne 'P8_SERVICE_FIXTURE_OUT' -or
      [IO.File]::ReadAllText((Join-Path $testRoot 'fixture.stderr')) -cne 'P8_SERVICE_FIXTURE_ERR'){throw 'SERVICE_FIXTURE_STREAMS'}
    $setupDenied=$false
    try{$null=Start-OwnedLocalService $node @('-e',$fixture) $testRoot (Join-Path $testRoot 'setup.stdout') (Join-Path $testRoot 'setup.stderr') $envTest -InjectAfterStart}catch{
      if($_.Exception.Message -cne 'SERVICE_START_FAILED'){throw};$setupDenied=$true
    }
    if(-not $setupDenied){throw 'SERVICE_FIXTURE_FAULT'}
    $sinkDenied=$false
    try{$null=Start-OwnedLocalService $node @('-e',$fixture) $testRoot (Join-Path $testRoot 'sink.stdout') (Join-Path $testRoot 'missing\sink.stderr') $envTest}catch{
      if($_.Exception.Message -cne 'SERVICE_START_FAILED'){throw};$sinkDenied=$true
    }
    if(-not $sinkDenied){throw 'SERVICE_FIXTURE_SINK'}
    Write-Output 'P8_FIELD_DIRECT_SERVICE_SELFTEST_PASS|EVIDENCE_PRESERVED';exit 0
  }
  $stage='PREFLIGHT';Require-FieldReadSources;Require-FieldReadSdk;Require-DirectJavaTools;Require-FieldReadPortsClear
  if($SubmissionMatrix){Require-SubmissionSources}
  if($ReviewerMatrix){Require-ReviewerSources}elseif($HistoryMatrix){Require-HistorySources}
  Require-Absent $root
  if($ReadOnlyPreflight){Write-Output 'P8_FIELD_DIRECT_READONLY_PREFLIGHT_PASS';exit 0}
  $stage='LOCK';$lock=New-RulesAffectedKeysRunLock (Join-Path $parent 'pal-rules-affected-keys-r01.lock') $parent
  Require-Absent $root;Require-FieldReadPortsClear
  $stage='WORKSPACE';Initialize-SecureWorkspace $root;$workspaceCreated=$true
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $copy=Join-Path $root 'cloud-firestore-emulator-v1.19.8.jar';Copy-Item -LiteralPath $jar -Destination $copy
  $rules=Join-Path $root 'firestore.rules';Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination $rules
  Require-OwnedFile $copy 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Require-OwnedFile $rules 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'CI'='1';'PATH'=((Split-Path $java -Parent)+';'+(Split-Path $node -Parent));
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);'GCLOUD_PROJECT'=$project;'GOOGLE_CLOUD_PROJECT'=$project;
    'FIREBASE_CONFIG'=('{"projectId":"'+$project+'"}');'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8095'}
  $stage='NODE_VERSION';$version=Invoke-Sdk14Process $node @('--version') $root 'node' 15000 1024 $environment
  if($version.ExitCode -ne 0 -or $version.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne 'v22.23.2'){throw 'NODE_VERSION'}
  $stage='JAVA_START'
  Require-OwnedFile $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
  Require-OwnedFile $copy 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Require-OwnedFile $rules 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  $service=Start-OwnedLocalService $java (Get-DirectJavaArguments $copy $rules) $root (Join-Path $root 'java.stdout') (Join-Path $root 'java.stderr') $environment
  $stage='JAVA_READY';Wait-OwnedLoopbackService $service 8095;Require-OnlyOwnedJavaListeners $service
  # Private bounded receipt, never printed; allows exact post-stop absence checks.
  [IO.File]::WriteAllText((Join-Path $root 'listener-binding.json'),([ordered]@{javaPid=$service.Process.Id;internalPort=$service.InternalPort;addressClass='EXACT_IPV4_LOOPBACK';fixedPorts=@(8095,9150,8285)}|ConvertTo-Json -Compress))
  $stage='MATRIX';Require-FieldReadSources;Require-FieldReadSdk
  if($SubmissionMatrix){Require-SubmissionSources}
  if($ReviewerMatrix){Require-ReviewerSources}elseif($HistoryMatrix){Require-HistorySources}
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  $matrixName=if($ReviewerMatrix){'package8-incident-reviewer.emulator.test.mjs'}elseif($HistoryMatrix){'package8-field-history-transactions.emulator.test.mjs'}elseif($SubmissionMatrix){'package8-field-submission-transactions.emulator.test.mjs'}else{'package8-field-read-transactions.emulator.test.mjs'}
  $matrix=Join-Path $repo ('tests\security-emulator\'+$matrixName)
  $test=Invoke-Sdk14Process $node @('--test','--test-reporter=tap','--test-concurrency=1',$matrix) $root 'emulator' 90000 2097152 $environment
  if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'};Require-OnlyOwnedJavaListeners $service
  $text=[IO.File]::ReadAllText((Join-Path $root 'emulator.stdout'))+"`n"+[IO.File]::ReadAllText((Join-Path $root 'emulator.stderr'))
  $evidence=if($ReviewerMatrix){Test-ReviewerEvidence $text $test.ExitCode}elseif($HistoryMatrix){Test-HistoryEvidence $text $test.ExitCode}elseif($SubmissionMatrix){Test-SubmissionEvidence $text $test.ExitCode}else{Test-FieldReadEvidence $text $test.ExitCode}
  if(-not $evidence){throw 'MATRIX_EVIDENCE'}
  $resultCode=0
}catch{
  if($_.Exception.Message -in @('SERVICE_TERMINATION_UNCERTAIN','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  Write-Output ('P8_FIELD_DIRECT_REASON='+(Get-DirectJavaFailureReason $_.Exception.Message))
  Write-Output ('P8_FIELD_DIRECT_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($null -ne $service){
    try{
      $ownedPid=$service.Process.Id
      $internalPort=if($null -ne $service.PSObject.Properties['InternalPort']){$service.InternalPort}else{0}
      Stop-OwnedLocalService $service
      Require-DirectJavaStoppedListeners $ownedPid $internalPort
    }catch{$safetyFailed=$true}
  }
  if($workspaceCreated){try{Require-FieldReadPortsClear;Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'}catch{$safetyFailed=$true}}
  if($null -ne $lock){if($uncertain -or $safetyFailed){$lock.Stream.Dispose()}else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$safetyFailed=$true}}}
}
if($uncertain -or $safetyFailed){Write-Output 'P8_FIELD_DIRECT_FAIL|FINAL_SAFETY_CHECK|LOCK_RETAINED';exit 97}
if($resultCode -eq 0){Write-Output 'P8_FIELD_DIRECT_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
exit $resultCode
