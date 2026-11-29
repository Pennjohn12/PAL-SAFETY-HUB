param([switch]$ApprovedDemoRun,[switch]$PreparationSelfTest,[switch]$ReadOnlyPreflight,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedDemoRun,$PreparationSelfTest,$ReadOnlyPreflight).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_FIELD_READ_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$parent='C:\Users\JVPAN\AppData\Local\Temp'
$root=Join-Path $parent 'pal-p8-field-read-transactions-r03'
$sdk=Join-Path $parent 'pal-p8-script-policy-3139c79-r03\candidate'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$cli='C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$project='demo-pal-package8-field-read-transactions';$ports=@(8095,4415,9150,8285)
$currentSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$resultCode=1;$emulatorInvoked=$false;$childReturned=$false;$uncertain=$false;$portsFailed=$false;$releaseFailed=$false

function Import-ReviewedDefinitions([string]$path,[long]$length,[string]$hash,[string[]]$names,[switch]$StreamType){
  $item=Get-Item -LiteralPath $path -Force
  # Match the reviewed repository-helper gate: regular/non-link, exact path,
  # owner and bytes. OneDrive cloud-backed regular files carry ReparsePoint
  # without LinkType; the attribute alone does not classify a symbolic link.
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $path -or $item.Length -ne $length -or
    (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -cne $currentSid -or
    (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $hash){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  if($StreamType){
    $add=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Add-Type'},$false))
    if($add.Count -ne 1 -or $add[0].CommandElements.Count -ne 3 -or $add[0].CommandElements[1].ParameterName -cne 'TypeDefinition'){throw 'STREAM_TYPE'}
    if(-not ('PalBoundedWriteStream' -as [type])){Add-Type -TypeDefinition ($add[0].CommandElements[2].SafeGetValue())}
  }
  foreach($name in $names){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'HELPER_DEFINITION'}
    # Function definitions only, exported into this script scope; never runner main.
    $definition=[regex]::Replace($found[0].Extent.Text,'\Afunction\s+','function script:')
    . ([scriptblock]::Create($definition))
  }
}
function Test-FieldReadEvidence([string]$text,[int]$exitCode){
  if($exitCode -ne 0 -or $text.Length -gt 4194304){return $false}
  $summary=@([regex]::Matches($text,'(?m)^# (tests|pass|fail|cancelled|skipped|todo) [^\r\n]*')|ForEach-Object{$_.Value.Trim()})
  if(($summary -join '|') -cne '# tests 1|# pass 1|# fail 0|# cancelled 0|# skipped 0|# todo 0'){return $false}
  foreach($marker in @('P8_FIELD_READ_MATRIX_PASS','P8_FIELD_READ_FIXTURE_CLEANUP_PASS')){
    if([regex]::Matches($text,('(?m)^# '+$marker+'\r?$')).Count -ne 1){return $false}
  }
  if($text.IndexOf('# P8_FIELD_READ_MATRIX_PASS') -ge $text.IndexOf('# P8_FIELD_READ_FIXTURE_CLEANUP_PASS')){return $false}
  if([regex]::Matches($text,'(?m)^ok 1 - exact field authorization uses real local Firestore transaction reads and rechecks on retry\r?$').Count -ne 1){return $false}
  if($text -match '(?m)^not ok '){return $false}
  return $true
}
function Get-FieldReadVersionEnvironment([hashtable]$environment,[string]$kind){
  if($kind -cnotin @('node','cli')){throw 'VERSION_ENVIRONMENT_KIND'}
  $copy=$environment.Clone()
  # Match the prior successful CLI14.11 version-only environment. Never remove
  # the copied/pinned binary override from actual emulator execution.
  if($kind -ceq 'cli'){$copy.Remove('FIRESTORE_EMULATOR_BINARY_PATH')}
  return $copy
}
function Require-FieldReadSources {
  Require-OwnedFile (Join-Path $repo 'firebase.package8.field-read-emulator.json') 240 '4a4828623abb2276f0156d6c2a48a6a53d5ae9896097b0e2a62ce5a1703ebc8d'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-field-read-transactions.emulator.test.mjs') 9075 'f355f946ba561923a6df1643abc25e47e96a804d8a18785b313fcde1fddff38e'
  Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  # The pinned matrix additionally validates all twelve actual composition hashes
  # before SDK loading. No new business code or deployed source is copied here.
}
function Require-FieldReadSdk {
  # Explicitly reviewed Oct20 successful strict-policy workspace, not fallback
  # discovery or an r05 retry. No manager, installation, repair or SDK import.
  Require-ExactWorkspaceAcl (Split-Path $sdk -Parent)
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_SCRIPT_POLICY_LOCAL_2026_10_20.json') 5510 '941ca2935b8a17ab01e758f9b956a430563f053a8a6c299b625d630dc409c1ed'
  foreach($name in @('package.json','pnpm-lock.yaml','pnpm-workspace.yaml','node_modules\firebase-admin\package.json')){
    $path=Join-Path $sdk $name
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'SDK_PREREQUISITE_MISSING'}
  }
  foreach($entry in @(@('package.json',409,'d2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419'),
    @('pnpm-lock.yaml',76272,'15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a'),
    @('pnpm-workspace.yaml',300,'05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894'))){
    Require-OwnedFile (Join-Path $repo ('functions-employee-link\'+$entry[0])) $entry[1] $entry[2]
    Require-OwnedFile (Join-Path $sdk $entry[0]) $entry[1] $entry[2]
  }
  $metadata=Get-Content -LiteralPath (Join-Path $sdk 'node_modules\firebase-admin\package.json') -Raw|ConvertFrom-Json
  if($metadata.name -cne 'firebase-admin' -or $metadata.version -cne '14.5.0'){throw 'SDK_PREREQUISITE_VERSION'}
  foreach($entry in @(
    @('node_modules\firebase-admin\package.json',8033,'7218ed3b779d8dce4581a51a5a554ff6cb12ea310916d9abe73336e5447f8000'),
    @('node_modules\firebase-functions\package.json',21268,'abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0'),
    @('node_modules\firebase-admin\lib\app\index.js',2473,'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b'),
    @('node_modules\firebase-admin\lib\firestore\index.js',5903,'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98'))){
    Require-OwnedFile (Join-Path $sdk $entry[0]) $entry[1] $entry[2]
  }
}
function Require-FieldReadTools {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
  Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Require-OwnedFile $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
  Require-OwnedFile (Join-Path $jdk 'receipt.json') 406 'b6787bbfc620fffc281db990da2579249c2d6e5ea80f85ddca7ae0faf676a472'
  Require-ExactWorkspaceAcl $jdk
  Require-TrustedAcl 'WORKSPACE' $jdk
  Require-TrustedAcl 'JDK_ROOT' (Join-Path $jdk 'jdk-21.0.12.1+1')
  Require-TrustedAcl 'BIN' (Split-Path $java -Parent)
  Require-TrustedAcl 'JAVA' $java
  Require-Sdk14SystemShell
}
function Require-FieldReadPortsClear {
  # Failure to obtain the listening-port inventory is not interpreted as clear.
  $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
  if(@($listeners|Where-Object{$_.LocalPort -in $ports}).Count){throw 'PORTS_NOT_CLEAR'}
}
try{
  $stage='HELPER_STREAM'
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-current-source-registry-validation.ps1') 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01' @(
    'Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants',
    'Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace') -StreamType
  $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  $stage='HELPER_ACL'
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1') 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8' @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')
  $stage='HELPER_PROCESS'
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1') 21128 '330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908' @(
    'Require-Sdk14SystemShell','Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')
  $stage='HELPER_LOCK';$lockHelper=Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1'
  Require-OwnedFile $lockHelper 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
  . $lockHelper
  $stage='SOURCE';Require-FieldReadSources
  if($PreparationSelfTest){
    $good="ok 1 - exact field authorization uses real local Firestore transaction reads and rechecks on retry`n# P8_FIELD_READ_MATRIX_PASS`n# P8_FIELD_READ_FIXTURE_CLEANUP_PASS`n# tests 1`n# pass 1`n# fail 0`n# cancelled 0`n# skipped 0`n# todo 0`n"
    if(-not (Test-FieldReadEvidence $good 0)){throw 'EVIDENCE_SELFTEST'}
    foreach($bad in @($good.Replace('# pass 1','# pass 0'),$good.Replace('# skipped 0','# skipped 1'),
      $good.Replace('# P8_FIELD_READ_MATRIX_PASS',''),$good.Replace('# P8_FIELD_READ_FIXTURE_CLEANUP_PASS',''),
      ($good+"# tests 1`n"),($good+"# P8_FIELD_READ_MATRIX_PASS`n"),($good+"not ok 2 - injected`n"),
      $good.Replace('ok 1 - exact','ok 1 - wrong'),
      $good.Replace('P8_FIELD_READ_MATRIX_PASS','TEMP_MARKER').Replace('P8_FIELD_READ_FIXTURE_CLEANUP_PASS','P8_FIELD_READ_MATRIX_PASS').Replace('TEMP_MARKER','P8_FIELD_READ_FIXTURE_CLEANUP_PASS'))){if(Test-FieldReadEvidence $bad 0){throw 'EVIDENCE_SELFTEST'}}
    if(Test-FieldReadEvidence $good 23){throw 'EVIDENCE_SELFTEST'}
    if((Quote-WindowsArgument 'space path') -cne '"space path"'){throw 'QUOTE_SELFTEST'}
    $rows=@([pscustomobject]@{ProcessId=2;ParentProcessId=1},[pscustomobject]@{ProcessId=3;ParentProcessId=2},[pscustomobject]@{ProcessId=99;ParentProcessId=98})
    if((@(Resolve-Descendants $rows 1) -join ',') -cne '2,3'){throw 'TREE_SELFTEST'}
    Write-Output 'P8_FIELD_READ_PREPARATION_SELFTEST_PASS';exit 0
  }
  $stage='SDK';Require-FieldReadSdk
  $stage='TOOLS';Require-FieldReadTools
  if($ReadOnlyPreflight){Write-Output 'P8_FIELD_READ_READONLY_PREFLIGHT_PASS';exit 0}
  $stage='LOCK';$lock=New-RulesAffectedKeysRunLock (Join-Path $parent 'pal-rules-affected-keys-r01.lock') $parent
  $stage='ABSENCE';Require-Absent $root;Require-FieldReadPortsClear
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  foreach($name in @('home','temp','appdata','localappdata','emulator-cache')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $cache=Join-Path $root 'emulator-cache'
  Copy-Item -LiteralPath $jar -Destination (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar')
  Require-OwnedFile (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar') 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Copy-Item -LiteralPath (Join-Path $repo 'firebase.package8.field-read-emulator.json') -Destination (Join-Path $root 'firebase.json')
  Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination (Join-Path $root 'firestore.rules')
  # Invoke-BoundedCapped clears inherited environment, including credentials.
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'='C:\Windows\System32\cmd.exe';'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'PATH'=((Split-Path $java -Parent)+';'+(Split-Path $node -Parent)+';C:\Windows\System32');'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);
    'GCLOUD_PROJECT'=$project;'GOOGLE_CLOUD_PROJECT'=$project;'FIREBASE_CONFIG'=('{"projectId":"'+$project+'"}');
    'FIREBASE_CLI_DISABLE_UPDATE_CHECK'='1';'NO_UPDATE_NOTIFIER'='1';'FIREBASE_EMULATORS_PATH'=$cache;
    'FIRESTORE_EMULATOR_BINARY_PATH'=(Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar')}
  $stage='VERSIONS'
  foreach($entry in @(@($node,'v22.23.2','node',15000),@($cli,'14.11.0','cli',60000))){
    $versionEnvironment=Get-FieldReadVersionEnvironment $environment $entry[2]
    $version=Invoke-Sdk14Process $entry[0] @('--version') $root $entry[2] $entry[3] 1024 $versionEnvironment
    if($version.ExitCode -ne 0 -or $version.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root ($entry[2]+'.stdout'))).Trim() -cne $entry[1]){throw 'VERSION'}
  }
  $stage='EMULATOR';Require-FieldReadSources;Require-FieldReadSdk;Require-FieldReadTools
  Require-OwnedFile (Join-Path $root 'firebase.json') 240 '4a4828623abb2276f0156d6c2a48a6a53d5ae9896097b0e2a62ce5a1703ebc8d'
  Require-OwnedFile (Join-Path $root 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
  Require-OwnedFile (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar') 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  $environment['FIRESTORE_EMULATOR_HOST']='127.0.0.1:8095'
  $matrix=Join-Path $repo 'tests\security-emulator\package8-field-read-transactions.emulator.test.mjs'
  $command='"'+$node+'" --test --test-reporter=tap --test-concurrency=1 "'+$matrix+'"'
  $emulatorInvoked=$true
  $child=Invoke-Sdk14Process $cli @('emulators:exec','--project',$project,'--config',(Join-Path $root 'firebase.json'),'--only','firestore',$command) $root 'emulator' 180000 2097152 $environment
  $childReturned=$true;$stage='EVIDENCE'
  $text=[IO.File]::ReadAllText((Join-Path $root 'emulator.stdout'))+"`n"+[IO.File]::ReadAllText((Join-Path $root 'emulator.stderr'))
  if(-not (Test-FieldReadEvidence $text $child.ExitCode)){throw 'MATRIX_EVIDENCE'}
  $stage='POSTCHECK';Require-FieldReadPortsClear
  Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  $resultCode=0
}catch{
  if($_.Exception.Message -in @('PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  if($_.Exception.Message -in @('SDK_PREREQUISITE_MISSING','SDK_PREREQUISITE_VERSION')){Write-Output ('P8_FIELD_READ_REASON='+$_.Exception.Message)}
  if($_.Exception.Message -in @('HELPER_PIN','HELPER_PARSE','STREAM_TYPE','HELPER_DEFINITION')){Write-Output ('P8_FIELD_READ_REASON='+$_.Exception.Message)}
  Write-Output ('P8_FIELD_READ_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($emulatorInvoked){try{Require-FieldReadPortsClear}catch{$portsFailed=$true}}
  if($null -ne $lock){
    if($portsFailed -or $uncertain -or ($emulatorInvoked -and -not $childReturned)){$lock.Stream.Dispose();$releaseFailed=$true}
    else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$releaseFailed=$true}}
  }
}
if($portsFailed -or $releaseFailed){Write-Output 'P8_FIELD_READ_FAIL|FINAL_SAFETY_CHECK|EVIDENCE_PRESERVED';exit 97}
if($resultCode -eq 0){Write-Output 'P8_FIELD_READ_DEMO_PASS|FIXTURE_CLEANUP_PASS|EVIDENCE_PRESERVED'}
exit $resultCode
