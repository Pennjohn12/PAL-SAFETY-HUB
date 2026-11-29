param([switch]$ApprovedP6FlowRun,[switch]$PreparationSelfTest,[switch]$Worker,[switch]$CreationDiagnostic,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedP6FlowRun,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or ($Worker -and -not $ApprovedP6FlowRun)){
  Write-Output 'P6_FLOW_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($Worker){
  $supervised=$false
  try{
    $text=[Environment]::GetEnvironmentVariable('PAL_P6_FLOW_SUPERVISOR_PID')
    if($text -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID)
      $parentProcess=Get-CimInstance Win32_Process -Filter ('ProcessId='+$text)
      $supervised=$null -ne $parentProcess -and $self.ParentProcessId -eq [long]$text -and
        $parentProcess.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $parentProcess.CommandLine -like '*package6-payroll-flow-run.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P6_FLOW_STOP|SUPERVISOR_REQUIRED';exit 1}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB';$tempParent='C:\Users\JVPAN\AppData\Local\Temp'
$root=Join-Path $tempParent $(if($CreationDiagnostic){'pal-p6-payroll-creation-diagnostic-runtime-r05'}else{'pal-p6-payroll-flow-runtime-r02'})
$outerRoot=Join-Path $tempParent $(if($CreationDiagnostic){'pal-p6-payroll-creation-diagnostic-supervisor-r05'}else{'pal-p6-payroll-flow-supervisor-r02'})
$retained=Join-Path $tempParent 'pal-p8-sdk-audit-patch-probe-r01'
$sdk=Join-Path $retained 'source'
$control=Join-Path $tempParent 'pal-rules-affected-keys-r01.lock'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$ports=@(8095,4415,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$service=$null;$created=$false;$uncertain=$false;$code=1
function Require-BrowserPortsClear {
  if(@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -in $ports}).Count){throw 'PORTS_NOT_CLEAR'}
}
function Get-BrowserListenerReason([object[]]$rows,[long]$owner,[int]$internal=0){
  if($owner -le 0 -or $null -eq $rows -or $internal -lt 0 -or $internal -gt 65535 -or $internal -in @(8095,4415,9150,8285)){return 'MODEL'}
  $seen=@{};$extra=@()
  foreach($row in $rows){
    if($null -eq $row){return 'MODEL'}
    foreach($key in @('LocalPort','OwningProcess','LocalAddress')){if($null -eq $row.PSObject.Properties[$key]){return 'MODEL'}}
    if(($row.LocalPort -isnot [int] -and $row.LocalPort -isnot [uint16] -and $row.LocalPort -isnot [uint32]) -or
      ($row.OwningProcess -isnot [int] -and $row.OwningProcess -isnot [uint32] -and $row.OwningProcess -isnot [long]) -or
      $row.LocalPort -lt 1 -or $row.LocalPort -gt 65535 -or $row.OwningProcess -le 0 -or $row.LocalAddress -isnot [string]){return 'MODEL'}
    if($row.LocalPort -notin @(8095,4415,9150,8285) -and $row.OwningProcess -ne $owner){continue}
    if($row.OwningProcess -ne $owner){return 'OWNER'}
    if($row.LocalAddress -cne '127.0.0.1'){return 'ADDRESS'}
    if($row.LocalPort -eq 4415 -or $seen.ContainsKey([int]$row.LocalPort)){return 'PORT'}
    $seen[[int]$row.LocalPort]=$true
    if($row.LocalPort -notin @(8095,9150,8285)){$extra+=,$row}
  }
  if($extra.Count -ne 1 -or @(@(8095,9150,8285)|Where-Object{-not $seen.ContainsKey($_)}).Count){return 'PORT'}
  if($internal -ne 0 -and $extra[0].LocalPort -ne $internal){return 'INTERNAL_CHANGED'}
  return 'PASS'
}
function Require-BrowserJavaListeners([object]$state){
  $rows=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
  $expected=if($null -ne $state.PSObject.Properties['InternalPort']){$state.InternalPort}else{0}
  if((Get-BrowserListenerReason $rows $state.Process.Id $expected) -cne 'PASS'){throw 'LISTENER_BINDING'}
  if($expected -eq 0){
    $extra=@($rows|Where-Object{$_.OwningProcess -eq $state.Process.Id -and $_.LocalPort -notin @(8095,9150,8285)})
    $state|Add-Member -NotePropertyName InternalPort -NotePropertyValue ([int]$extra[0].LocalPort)
  }
}
function Require-PayrollFlowSources {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-flow-candidate.mjs') 5958 'd1afc4dd4291ff3f4c2398d01569485dc89d31c508cfeb05f3a9954d520d1486'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-flow-source.mjs') 7938 'cccc44d7d1468384bc9e4b517dc4fb70733d6b1f287e4aada62e6a3944646122'
  Require-OwnedFile (Join-Path $repo 'tools\package6-sensitive-separation-candidate.mjs') 10681 'baab0dfcc2042fd06d96f83a6b58b6114406265e5697b904b4df0fc4117a7301'
  Require-OwnedFile (Join-Path $repo 'tools\package8-legacy-incident-candidate.mjs') 6140 'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a'
  Require-OwnedFile (Join-Path $repo 'tools\package8-legacy-backend-source.mjs') 5373 '71e2ecdde109eb77357433e572f14869fc216abae91dad8e1cd52ab2256066d7'
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_6_PAYROLL_FLOW_SOURCE_MANIFEST.json') 6173 '178769851f02186aa029c2036f920d581569cc118e2e505e21cdcb80328e57b0'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package6-payroll-flow.emulator.test.mjs') 10319 '9f6c2468c82f1f14c7318decf05425cc86c94ceb1246919ed0892d1fa253792e'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package6-payroll-runtime-fixture.mjs') 16919 'e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package6-payroll-commit-witness.mjs') 9500 '2036feafb57ebf4e43a5390f1702b07c7f516c7d093416a5f5ba51659ed7e2ba'
  Require-OwnedFile (Join-Path $repo 'tests\helpers\package6-payroll-flow-fixture.mjs') 5491 '3c18b3b8a1f992d8ec4be25501c6f9f715d60ecd7c4333b5fae640715e901eb3'
  Require-OwnedFile (Join-Path $repo 'tests\helpers\sensitive-payroll-review-fixture.mjs') 3173 '97618a4304d93b9aeb417572d0f461244e3bd4683401aa1a52206d74d039df48'
  Require-OwnedFile (Join-Path $repo 'tests\rules-affected-keys-fixture-ownership.mjs') 1063 '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
  Require-OwnedFile (Join-Path $repo 'tools\package8-firestore-loopback-connect-guard.mjs') 2048 'b6a075ab4820f826944f849579a9eafba20915f113c7851992dd67e9ea798545'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-flow-evidence.mjs') 3016 'd0d955d5cbb3b36807340f1366a62a45f44d39251bbf30adca1da6f29ba8bdd6'
  Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  Require-OwnedFile (Join-Path $repo 'functions\index.js') 81155 '0aabe315abbcb65be88dd2ec5917ea94aa694a64f99d38dbe47c0dd13f5d5ad5'
  Require-OwnedFile (Join-Path $repo 'firestore.linked-field.candidate.rules') 15436 '54a19796b918d1037da131add0d521168d1251ced9a55b2f175849ef1b00312c'
  Require-OwnedFile (Join-Path $repo 'assets\js\legacy-field-form-boundary.js') 1357 '74144bc8db04a3a5f586f48a934b6abd88ec818ddabb4f32d7e7a45c7eb3839b'
  Require-OwnedFile (Join-Path $repo 'storage.rules') 5217 '997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730'
  Require-OwnedFile (Join-Path $repo 'functions\ordinary-field-history.js') 11730 '2c6b14e0fe35331109dca42596a1831006285ac00549df21ce037512936e17e7'
  Require-OwnedFile (Join-Path $repo 'functions-employee-link\activation-mode.js') 271 '156b286eeefea0545a256f9c791359313e7b71c7a696419f80f61ea31bc20702'
  Require-OwnedFile (Join-Path $repo 'functions-employee-link\callable-error.js') 701 '53c212f40e2e7137f0d0fe14b6d7bf86a9b58e3f7000a7b3b4c1cddde199d2aa'
  Require-OwnedFile (Join-Path $repo 'functions-employee-link\privileged-auth-policy.js') 9185 '6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046'
  Require-OwnedFile (Join-Path $repo 'functions-public-intake\sensitive-vault-policy.js') 9084 '1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6'
  Require-OwnedFile (Join-Path $repo 'functions\employee-link-policy.js') 18191 '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f'
  Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-access.js') 17240 '1da4205f0941b41582d55ccefb1677a45f8b58cab1bde87ecce07e5feb34f3a6'
  Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-production-binding.js') 1720 '3de550530d8b83b36267805c77182351139639c8c5b9d2af5a9ace878da7ad98'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-authorization.js') 2297 '1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-completion-policy.js') 2417 '59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-facts-reader.js') 7168 '0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-firestore-authorization.js') 2985 '0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-catalog.json') 34399 '2519926321780e1b35a9d491968a929195ac0ca847c740208fb9a40294f48b3a'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-payload.js') 4154 '66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-policy.js') 7583 '871360ddd27d72f4891685e326a2aa2e976dc8756b0cfc5397807ccddf65a3ae'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-transaction.js') 5675 '05f074b228bf90d4f49dbeb1f36ed297548823163812c00ad84829acec1913db'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-production-read-binding.js') 1743 'b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-project-normalizer.js') 2213 'b0daa55e5a6b6500738f4a7aaf05262683a80ea521e41f0076cb6226b2b03b3e'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-record-receipts.js') 4540 '8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-request-contract.js') 5159 '1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-session-service.js') 6079 '65765eb6e4d34596e629e2c8c6eaac05cebaa09a150c85a61d5cd4cfb6e628bc'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-snapshot-providers.js') 2142 'c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-binding.js') 1826 'a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-production-binding.js') 3309 '1cf5554e1acd6d930651c40fc20a3dee8745a40d30d66cbfe373e3834c2b5148'
  Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-transaction.js') 9405 'ab415c1c7690368019b1d49eb5e717a26833d3d2fd41b576984a4684fb843b08'
  Require-OwnedFile (Join-Path $repo 'functions\linked-identity-pair-projection.js') 3511 '227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e'
  Require-OwnedFile (Join-Path $repo 'functions\linked-project-policy.js') 2804 'b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd'
  Require-OwnedFile (Join-Path $repo 'functions\public-capability-policy.js') 5856 '8e880e27a170d9468664312da68e6de37a35e31996b7c3d5ec1ade517ee7035a'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-ordinary-projection.js') 3103 '7732ed9531d2affea959f3494a36c441947de6c865e615a1235d226df7b64cca'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-payroll-crew-service.js') 13055 '71c557f51471071b5d4a5e5db390c96ad873ccb9366ed8a4475daa787b0f7d27'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-payroll-review-policy.js') 3049 'f6f16c2f50d92375fa0c0de3c36d4cad02506b084db5ad6e605f376accf3fce6'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-payroll-review-service.js') 5699 '31b6338cc04393895dc357b1d1b067a15e78d37b781779c14939a16ff3f45413'
  Require-OwnedFile (Join-Path $repo 'functions\two-person-approval-policy.js') 1737 '6334fda3553fab1c02614110a93361d1152cc81c5301d0cbc9a020c9b7ffec4e'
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
  $stage='PINS';Require-PayrollFlowSources
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  Require-Absent $root;Require-Absent $control;Require-BrowserPortsClear
  if($PreparationSelfTest){Require-Absent $outerRoot;Write-Output 'P6_FLOW_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION';exit 0}
  if(-not $Worker){
    $stage='SUPERVISOR';Require-Absent $outerRoot;Initialize-SecureWorkspace $outerRoot;$created=$true
    $attempt=[IO.File]::Open((Join-Path $outerRoot 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$attempt.WriteByte(1);$attempt.Flush($true)}finally{$attempt.Dispose()}
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $outerRoot $name)|Out-Null}
    $envOuter=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $outerRoot 'home');'USERPROFILE'=(Join-Path $outerRoot 'home');'TEMP'=(Join-Path $outerRoot 'temp');'TMP'=(Join-Path $outerRoot 'temp');
      'APPDATA'=(Join-Path $outerRoot 'appdata');'LOCALAPPDATA'=(Join-Path $outerRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $outerRoot 'home');
      'PAL_P6_FLOW_SUPERVISOR_PID'=[string]$PID}
    $workerArgs=@('-NoProfile','-File',(Join-Path $repo 'tools\package6-payroll-flow-run.ps1'),'-ApprovedP6FlowRun','-Worker','-Executor','CONTROL_ROOM')
    if($CreationDiagnostic){$workerArgs+='-CreationDiagnostic'}
    $r=Invoke-Sdk14Process $hostFile $workerArgs $outerRoot 'emulator' 180000 2097152 $envOuter
    if($r.ExitCode -eq 97){$uncertain=$true;throw 'WORKER_UNCERTAIN'}
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $outerRoot 'emulator.stdout')).Trim() -cne
      'P6_FLOW_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'){throw 'WORKER_FAILED'}
    $code=0
  }else{
    $stage='JAVA_PINS'
    Import-ReviewedDefinitions (Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1') 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8' @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')
    $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
    Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-server-pending-run.ps1') 20578 '415f3390189a34c5681ef2034d36e8d21e9f68b59d57c57e8bfdcfed2126a427' @('Require-ServerPendingSdkFile','Require-ServerPendingSdk')
    Require-ServerPendingSdk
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
      'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);'GCLOUD_PROJECT'='demo-pal-package6-payroll-flow';
      'GOOGLE_CLOUD_PROJECT'='demo-pal-package6-payroll-flow';'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8095';'PAL_APPROVED_P6_FLOW'='CONTROL_ROOM_ONE_RUN';'METADATA_SERVER_DETECTION'='none'}
    $environment['PAL_P6_FLOW_MODE']=if($CreationDiagnostic){'CREATION_DIAGNOSTIC'}else{'COMBINED'}
    $argsJava=@('-Duser.language=en',('-Duser.home='+(Join-Path $root 'home')),('-Djava.io.tmpdir='+(Join-Path $root 'temp')),
      '-jar',$copy,'--host','127.0.0.1','--port','8095','--webchannel_port','8285','--websocket_port','9150',
      '--rules',$rules,'--project_id','demo-pal-package6-payroll-flow','--single_project_mode','true')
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
    [IO.File]::WriteAllText((Join-Path $root 'listener-binding.json'),([ordered]@{javaPid=$service.Process.Id;internalPort=$service.InternalPort;fixedPorts=@(8095,9150,8285)}|ConvertTo-Json -Compress))
    $stage='MATRIX';Require-PayrollFlowSources
    $entry=Join-Path $repo 'tests\security-emulator\package6-payroll-flow.emulator.test.mjs'
    $testResult=Invoke-Sdk14Process $node @('--test','--test-reporter=tap','--test-concurrency=1',$entry) $root 'emulator' 90000 2097152 $environment
    if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'};Require-BrowserJavaListeners $service
    $stage='EVIDENCE'
    $classifier=Join-Path $repo 'tools\package6-payroll-flow-evidence.mjs'
    $evidenceFlag=if($CreationDiagnostic){'--approved-creation-evidence'}else{'--approved-local-evidence'}
    $classified=Invoke-Sdk14Process $node @($classifier,$evidenceFlag,[string]$testResult.ExitCode) $root 'offline' 15000 4096 $environment
    if($classified.ExitCode -ne 0 -or $classified.StderrLength -ne 0){throw 'CLASSIFIER_FAILED'}
    $value=[IO.File]::ReadAllText((Join-Path $root 'offline.stdout'))|ConvertFrom-Json
    if((@($value.PSObject.Properties.Name|Sort-Object)-join '|') -cne 'pass|phase' -or $value.pass -isnot [bool] -or $value.phase -isnot [string]){throw 'CLASSIFIER_FAILED'}
    $phases=@('NOT_OBSERVED','EVIDENCE_INVALID','P6_FLOW_GUARD_PASS','P6_FLOW_SEEDED','P6_FLOW_DENIALS_PASS','P6_FLOW_CREATION_PASS','P6_FLOW_SUBMIT_PASS','P6_FLOW_REPLAY_PASS','P6_FLOW_CHECKOUT_PASS','P6_FLOW_CORRECTIONS_PASS','P6_FLOW_REVIEW_PASS','P6_FLOW_REVOCATION_PASS','P6_FLOW_MATRIX_PASS','P6_FLOW_FIXTURE_CLEANUP_PASS','P6_FLOW_CLOSED_PASS')
    if($CreationDiagnostic){$phases+=@('P6_FLOW_DIAGNOSTIC_PASS','P6_FLOW_CREATION_REPLAY_PASS')}
    if($value.phase -cnotin $phases){throw 'CLASSIFIER_FAILED'}
    if(-not $value.pass){Write-Output ('P6_FLOW_PHASE='+$value.phase);throw 'MATRIX_EVIDENCE'}
    if($value.phase -cne 'P6_FLOW_CLOSED_PASS' -or $testResult.ExitCode -ne 0){throw 'MATRIX_EVIDENCE'}
    $stage='POSTFLIGHT';Require-PayrollFlowSources
    Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    $code=0
  }
}catch{
  if($_.Exception.Message -cin @('WORKER_UNCERTAIN','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','SERVICE_TERMINATION_UNCERTAIN')){$uncertain=$true}
  Write-Output ('P6_FLOW_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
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
if($uncertain){Write-Output 'P6_FLOW_SAFETY_UNCERTAIN|LOCK_AND_EVIDENCE_PRESERVED';exit 97}
if($code -eq 0){
  if($Worker){Write-Output 'P6_FLOW_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
  else{Write-Output 'P6_FLOW_SUPERVISED_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
}
exit $code
