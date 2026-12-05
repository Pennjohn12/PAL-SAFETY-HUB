param([switch]$ApprovedDailyCompletionRun,[switch]$PreparationSelfTest,[switch]$Worker,[switch]$CheckSupervisionOnly,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedDailyCompletionRun,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM' -or
  ($Worker -and -not $ApprovedDailyCompletionRun) -or ($CheckSupervisionOnly -and -not $Worker)){
  Write-Output 'P8_DAILY_COMPLETION_RUNTIME_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($Worker){
  $supervised=$false
  try{
    $text=[Environment]::GetEnvironmentVariable('PAL_DAILY_COMPLETION_SUPERVISOR_PID')
    if($text -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
      $owner=Get-CimInstance Win32_Process -Filter ('ProcessId='+$text) -ErrorAction Stop
      $supervised=$null -ne $owner -and $self.ParentProcessId -eq [long]$text -and
        $owner.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $owner.CommandLine -like '*package8-daily-completion-run.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P8_DAILY_COMPLETION_RUNTIME_STOP|SUPERVISOR_REQUIRED';exit 1}
  if($CheckSupervisionOnly){Write-Output 'P8_DAILY_COMPLETION_RUNTIME_SUPERVISION_PASS';exit 0}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB';$parent='C:\Users\JVPAN\AppData\Local\Temp'
$root=Join-Path $parent 'pal-p8-daily-completion-runtime-r01';$outerRoot=Join-Path $parent 'pal-p8-daily-completion-supervisor-r01'
$control=Join-Path $parent 'pal-rules-affected-keys-r01.lock';$sdk=Join-Path $parent 'pal-p8-sdk-audit-patch-probe-r01\source'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified';$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$project='demo-pal-package8-field-read-transactions';$ports=@(8095,4415,9150,8285)
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$service=$null;$created=$false;$uncertain=$false;$code=1
function Require-DailyCompletionSources {
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json') 29257 'c6774e7f76369c1cc9b4da6828c4a653bfa3c72ed0dbdcb4d1e3d32ff5534452'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\reconciliation-runtime-fixture.mjs') 6000 'c565fe677d1dd81a30e491cabc6f16d5a9db6c62b4549221c7cd7afee88276fa'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\connected-submission-fixture.mjs') 1714 '8b9c145ee59ab58cef52ef93ae824fa55bab5ff60cb043a727cb04399e4d2922'
  Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-daily-completion.emulator.test.mjs') 6420 'e1f38cabf5216d92036710adaa0593f361171ff4865d948ba9264df74781927f'
  Require-OwnedFile (Join-Path $repo 'tools\package8-firestore-loopback-connect-guard.mjs') 2048 'b6a075ab4820f826944f849579a9eafba20915f113c7851992dd67e9ea798545'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\daily-completion-source-loader.mjs') 2698 'dcecf08d185261436c022ae1964abf212c311a1550512f41cba0527f7d994fb1'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\daily-completion-runtime-fixture.mjs') 5573 '1f7467ca862edbd4663eb4a9765f20ca9e4f032d6b9ccb54b5bad3f4bf9c1d1c'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\daily-revision-runtime-fixture.mjs') 10475 '597be7fe3bb0a570488cd86270650cb24ef1e087dbd33fcd93fb11d9e05b5dc4'
  Require-OwnedFile (Join-Path $repo 'tests\rules-affected-keys-fixture-ownership.mjs') 1063 '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
  $bundleRoot=Join-Path $parent 'pal-p8-daily-completion-sdk-r01'
  Require-ExactWorkspaceAcl $bundleRoot
  Require-OwnedFile (Join-Path $bundleRoot 'offline.stdout') 489225 '8af04d0ba5783d97fa2a44cdc3aebb8e3f367478cc71be86e062c9cbd5ec4856'
  Require-OwnedFile (Join-Path $bundleRoot 'node.stdout') 110 '91714565dc8b39d92c73158e48f408a0ed03233aa7ceb96e728d2ab78d0b89f3'
  Require-OwnedFile (Join-Path $bundleRoot 'node.stderr') 0 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  Require-OwnedFile (Join-Path $bundleRoot 'node.result.json') 90 '239f12788095975c7012731a03674d6308cef4f904635ae171592733a49057e1'
  $manifest=Get-Content -LiteralPath (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json') -Raw|ConvertFrom-Json
  if($manifest.files.Count -ne 69 -or $manifest.canonicalFiles -ne 48 -or $manifest.callableNames.Count -ne 17){throw 'SOURCE_MANIFEST'}
  foreach($row in $manifest.files){
    if($row.source -cin @('generated-candidate-entry','GENERATED_FIXED_CLASSIFIER_FACTORY','GENERATED_PINNED_SIGNATURE_V2','GENERATED_FIXED_COMPLETION_FACTORY')){continue}
    if($row.source -cnotmatch '^(functions|functions-employee-link|assets/js)/[-A-Za-z0-9_.]+$' -or $row.sourceSha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'SOURCE_MANIFEST'}
    $file=Join-Path $repo $row.source;$item=Get-Item -LiteralPath $file -Force
    if($item.Length -gt 262144){throw 'SOURCE_SIZE'}
    Require-OwnedFile $file $item.Length $row.sourceSha256
  }
}
function Require-DailyCompletionSdkFile([string]$path,[long]$length,[string]$hash) {
  # pnpm's imported package files are NTFS hardlinks, not symbolic/reparse
  # files. The already-qualified JS SDK verifier permits those regular inodes.
  # Keep this exception SDK-scoped: exact bytes/name/owner plus trusted file
  # DACL still required. Inode ACLs also apply through every hardlink alias.
  if(-not [IO.Path]::IsPathFullyQualified($path) -or [IO.Path]::GetFullPath($path) -cne $path -or
    -not $path.StartsWith($sdk+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'SDK_FILE_SCOPE'}
  $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if($item.PSIsContainer -or $item.LinkType -notin @($null,'HardLink') -or $item.FullName -cne $path -or $item.Length -ne $length -or
    (Get-OwnerSid $path) -notin @($currentSid,'S-1-5-18','S-1-5-32-544') -or (Hash-Of $path) -cne $hash){throw 'SDK_FILE_PROVENANCE'}
  Require-TrustedAcl 'WORKSPACE' $path
}
function Require-DailyCompletionSdk {
  Require-ExactWorkspaceAcl (Split-Path $sdk -Parent)
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\.pnpm\gcp-metadata@9.2.0\node_modules\gcp-metadata\build\src\index.js') 16630 '8514ef5f3cf739ceb34c1e9e15d9dd1bc6c6523dfd72c76d2209b17deaf12752'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\package.json') 8033 '7218ed3b779d8dce4581a51a5a554ff6cb12ea310916d9abe73336e5447f8000'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-functions\package.json') 21268 'abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'pnpm-lock.yaml') 76308 'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\.pnpm\lock.yaml') 76308 'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\lib\index.js') 3161 '75839b6601d5fbf0854ae2049e7868a713aee340b0a4d65e7ba83291a2f7c9cd'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\lib\app\index.js') 2473 '8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\lib\firestore\index.js') 5903 '6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\lib\auth\index.js') 4253 '54bda799ba9b930882cc0efdf48b7c1f2f8440e6c4ed094796a734c3f19206f2'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-admin\lib\storage\index.js') 3206 '79417dd5feab71114e4d6d504fac1282c559c631b878b783e5c52f556d69416b'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-functions\lib\v2\providers\https.js') 7464 'd04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-functions\lib\params\index.js') 8696 '90496b7e39236b80a73f48d58869682aa0f6ef09f54235714fb63160796e7890'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-functions\lib\v2\options.js') 8884 'bc4c28b3060367ad14a9bce2fffdea18ef79e79c7ffda84e653d9e19e0f27fcb'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\firebase-functions\lib\params\types.js') 15867 '3a66c9fb62e31ab35744c6070ea5f13eded9bca9a5a22e7461b46e693dc258b7'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'package.json') 409 'd2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'pnpm-workspace.yaml') 338 'f7f8cecd461c9a1150b6dd1e13020daa8b0d786d45e01eb19803d498e29c567d'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\@google-cloud\functions-framework\package.json') 2090 '4a12b753dc9489e7c4178ab35659a123c1d2fd286df7b71913f0c6aafa30d3b8'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\.pnpm\body-parser@2.4.0\node_modules\body-parser\package.json') 1560 '9410a56eb52cfe53ec48f013c872d4d336bb1cad66ea166bf3d97d2807bf542a'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\.pnpm\fast-uri@3.1.9\node_modules\fast-uri\package.json') 1983 '06728ad83c4df979c6895d089452622441e34afe9b1c24584e2acac8d94a2876'
  Require-DailyCompletionSdkFile (Join-Path $sdk 'node_modules\.pnpm\qs@6.16.1\node_modules\qs\package.json') 3193 'cf56c0fdeb9588f3708f93c3a91004c6726f67ed7b5123f460a26f49cda79125'
  Require-OwnedFile (Join-Path (Split-Path $sdk -Parent) 'fixture-zero.stdout') 279 'a2bd679a8e7117aec6211774d795772690a02ee111db0dda85e34fd95607cfa3'
}
function Get-DailyCompletionEvidence([string]$stdout,[string]$stderr,[int]$exitCode){
  $bad=[pscustomobject]@{Pass=$false;Phase='EVIDENCE_INVALID'}
  if($stdout.Length -gt 2097152 -or $stderr.Length -ne 0){return $bad}
  $expected=@('GUARD_PASS','SEEDED','JOURNEY_PASS','ORIGINAL_PRESERVED_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')|ForEach-Object{'# P8_DAILY_COMPLETION_RUNTIME_'+$_}
  $lines=@($stdout.Replace("$([char]13)$([char]10)","$([char]10)").Split([char]10))
  # TAP redirects SDK warnings into stdout; zero stderr is insufficient.
  # Accept only this fixed suite's grammar, never extra warnings/provider text.
  foreach($line in $lines){
    if($line -ceq '' -or $expected -ccontains $line -or $line -cin @('TAP version 13','1..1',
      '# Subtest: daily completion preserves original with request-bound signatures and finalization',
      'ok 1 - daily completion preserves original with request-bound signatures and finalization')){continue}
    if($line -cmatch '^# (tests|suites|pass|fail|cancelled|skipped|todo) [0-9]+$' -or
      $line -cmatch '^# duration_ms [0-9]+(\.[0-9]+)?$' -or
      $line -cmatch '^  (---|\.\.\.|duration_ms: [0-9]+(\.[0-9]+)?|type: ''test'')$'){continue}
    return $bad
  }
  $observed=@($lines|Where-Object{$_.Contains('P8_DAILY_COMPLETION_RUNTIME_')})
  if($observed.Count -gt $expected.Count){return $bad}
  for($i=0;$i -lt $observed.Count;$i++){if($observed[$i] -cne $expected[$i]){return $bad}}
  $phase=if($observed.Count){$observed[-1].Substring(2)}else{'NOT_OBSERVED'}
  $pass=$exitCode -eq 0 -and $observed.Count -eq $expected.Count
  foreach($pair in @(@('tests',1),@('suites',0),@('pass',1),@('fail',0),@('cancelled',0),@('skipped',0),@('todo',0))){
    $rows=@($lines|Where-Object{$_.StartsWith('# '+$pair[0]+' ')})
    if($rows.Count -ne 1 -or $rows[0] -cne ('# '+$pair[0]+' '+$pair[1])){$pass=$false}
  }
  $ok=@($lines|Where-Object{$_ -cmatch '^ok [0-9]+ - '})
  if($ok.Count -ne 1 -or $ok[0] -cne 'ok 1 - daily completion preserves original with request-bound signatures and finalization' -or
    @($lines|Where-Object{$_ -cmatch '^(not ok |Bail out!)'}).Count){$pass=$false}
  return [pscustomobject]@{Pass=[bool]$pass;Phase=$phase}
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
  Import-ReviewedDefinitions $loader 16163 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8' @('Require-FieldReadPortsClear')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-field-read-direct-java-run.ps1') 25817 'b213f0d39a101e37d851b5d70ae685bcf4a6fcb7dad81da27aa239d06c37e6c4' @(
    'Get-DirectJavaArguments','Require-DirectJavaTools','Get-DirectJavaListenerReason','Require-OnlyOwnedJavaListeners','Require-DirectJavaStoppedListeners')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-owned-local-service.ps1') 3885 '8a3036d163d1b7b3792500a981a0fce8fa9adc16bbaa530d6306a6804d1e47c9' @('Start-OwnedLocalService','Stop-OwnedLocalService','Wait-OwnedLoopbackService')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1') 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78' @('New-RulesAffectedKeysRunLock','Remove-OwnedRulesAffectedKeysRunLock')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-reconciliation-process-diagnostic.ps1') 3021 '0f4b205b58db7e4ca1c629aacf886682d77be3f24098b9ff56a8485e5493394d' @('Get-ReconciliationDescendantObservation','Write-ReconciliationProcessObservation','Get-ReconciliationObservedProcessDefinition')
  # Same pinned bounded process body, with ONE fixed pre-stop observation.
  . ([scriptblock]::Create((Get-ReconciliationObservedProcessDefinition (Join-Path $repo 'tools\package8-current-source-registry-validation.ps1'))))
  $stage='PREFLIGHT';Require-DailyCompletionSources;Require-DailyCompletionSdk;Require-DirectJavaTools;Require-FieldReadPortsClear
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  Require-Absent $root;Require-Absent $control
  if($Worker){Require-ExactWorkspaceAcl $outerRoot}else{Require-Absent $outerRoot}
  if($PreparationSelfTest){Write-Output 'P8_DAILY_COMPLETION_RUNTIME_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION';exit 0}
  if(-not $Worker){
    $stage='SUPERVISOR';Initialize-SecureWorkspace $outerRoot;$created=$true
    $attempt=[IO.File]::Open((Join-Path $outerRoot 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$attempt.WriteByte(1);$attempt.Flush($true)}finally{$attempt.Dispose()}
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $outerRoot $name)|Out-Null}
    $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $outerRoot 'home');'USERPROFILE'=(Join-Path $outerRoot 'home');'TEMP'=(Join-Path $outerRoot 'temp');'TMP'=(Join-Path $outerRoot 'temp');
      'APPDATA'=(Join-Path $outerRoot 'appdata');'LOCALAPPDATA'=(Join-Path $outerRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $outerRoot 'home');
      'PAL_DAILY_COMPLETION_SUPERVISOR_PID'=[string]$PID}
    $r=Invoke-Sdk14Process $hostFile @('-NoProfile','-File',$PSCommandPath,'-ApprovedDailyCompletionRun','-Worker','-Executor','CONTROL_ROOM') $outerRoot 'emulator' 180000 2097152 $environment
    if($r.ExitCode -eq 97){$uncertain=$true;throw 'WORKER_UNCERTAIN'}
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $outerRoot 'emulator.stdout')).Trim() -cne
      'P8_DAILY_COMPLETION_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'){throw 'WORKER_FAILED'}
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
      'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8095';'PAL_APPROVED_DAILY_COMPLETION_RUNTIME'='CONTROL_ROOM_ONE_RUN';'METADATA_SERVER_DETECTION'='none'}
    $stage='JAVA_START';Require-DirectJavaTools
    $service=Start-OwnedLocalService $java (Get-DirectJavaArguments $copy $rules) $root (Join-Path $root 'java.stdout') (Join-Path $root 'java.stderr') $environment
    $stage='JAVA_READY';Wait-OwnedLoopbackService $service 8095;Require-OnlyOwnedJavaListeners $service
    [IO.File]::WriteAllText((Join-Path $root 'listener-binding.json'),([ordered]@{javaPid=$service.Process.Id;internalPort=$service.InternalPort;fixedPorts=@(8095,9150,8285)}|ConvertTo-Json -Compress))
    $stage='MATRIX';Require-DailyCompletionSources;Require-DailyCompletionSdk
    $entry=Join-Path $repo 'tests\security-emulator\package8-daily-completion.emulator.test.mjs'
    $r=Invoke-Sdk14Process $node @('--test','--test-reporter=tap','--test-concurrency=1',$entry) $root 'emulator' 90000 2097152 $environment
    if($service.Process.HasExited){throw 'SERVICE_EARLY_EXIT'};Require-OnlyOwnedJavaListeners $service
    $value=Get-DailyCompletionEvidence ([IO.File]::ReadAllText((Join-Path $root 'emulator.stdout'))) ([IO.File]::ReadAllText((Join-Path $root 'emulator.stderr'))) $r.ExitCode
    if(-not $value.Pass){Write-Output ('P8_DAILY_COMPLETION_RUNTIME_PHASE='+$value.Phase);throw 'MATRIX_EVIDENCE'}
    $stage='POSTFLIGHT';Require-DailyCompletionSources;Require-DailyCompletionSdk;$code=0
  }
}catch{
  if($_.Exception.Message -cin @('WORKER_UNCERTAIN','PROCESS_TIMEOUT','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','SERVICE_TERMINATION_UNCERTAIN')){$uncertain=$true}
  Write-Output ('P8_DAILY_COMPLETION_RUNTIME_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($null -ne $service){try{
    $ownedPid=$service.Process.Id;$internalPort=if($null -ne $service.PSObject.Properties['InternalPort']){$service.InternalPort}else{0}
    Stop-OwnedLocalService $service;Require-DirectJavaStoppedListeners $ownedPid $internalPort
  }catch{$uncertain=$true}}
  if($created){try{Require-FieldReadPortsClear;Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'}catch{$uncertain=$true}}
  if($null -ne $lock){if($uncertain){$lock.Stream.Dispose()}else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$uncertain=$true}}}
  if(-not $Worker -and $created -and (Test-Path -LiteralPath $control)){$uncertain=$true}
}
if($uncertain){Write-Output 'P8_DAILY_COMPLETION_RUNTIME_SAFETY_UNCERTAIN|LOCK_AND_EVIDENCE_PRESERVED';exit 97}
if($code -eq 0){
  if($Worker){Write-Output 'P8_DAILY_COMPLETION_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
  else{Write-Output 'P8_DAILY_COMPLETION_RUNTIME_SUPERVISED_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED'}
}
exit $code
