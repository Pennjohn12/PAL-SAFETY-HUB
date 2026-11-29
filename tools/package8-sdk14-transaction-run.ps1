param([switch]$ApprovedDemoRun,[switch]$ApprovedOfflineOnly,[switch]$ApprovedCliVersionOnly,[switch]$PreparationSelfTest,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedDemoRun,$ApprovedOfflineOnly,$ApprovedCliVersionOnly,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_SDK14_DEMO_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk14-transactions-r04'
if($ApprovedOfflineOnly){$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk14-offline-diagnostic-r02'}
if($ApprovedCliVersionOnly){$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk14-cli-version-diagnostic-r03'}
$parent='C:\Users\JVPAN\AppData\Local\Temp'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$cli='C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$jdk='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\jdk-21.0.12.1-verified'
$jar='C:\Users\JVPAN\.cache\firebase\emulators\cloud-firestore-emulator-v1.19.8.jar'
$java=Join-Path $jdk 'jdk-21.0.12.1+1\bin\java.exe'
$project='demo-pal-package8-sdk14-transactions'
$ports=@(8094,4414,9150,8285)
$stage='HELPERS';$lock=$null;$resultCode=1;$releaseFailed=$false;$emulatorInvoked=$false;$portsFailed=$false;$childReturned=$false;$processUncertain=$false;$offlineInvoked=$false
$currentSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Get-Sdk14Environment([string]$workspace){
  $cache=Join-Path $workspace 'emulator-cache'
  @{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'=$env:ComSpec;'CI'='1';
    'HOME'=(Join-Path $workspace 'home');'USERPROFILE'=(Join-Path $workspace 'home');'TEMP'=(Join-Path $workspace 'temp');'TMP'=(Join-Path $workspace 'temp');
    'APPDATA'=(Join-Path $workspace 'appdata');'LOCALAPPDATA'=(Join-Path $workspace 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $workspace 'home');
    'PATH'=((Split-Path $java -Parent)+';'+(Split-Path $node -Parent));'JAVA_HOME'=(Split-Path (Split-Path $java -Parent) -Parent);
    'GCLOUD_PROJECT'=$project;'GOOGLE_CLOUD_PROJECT'=$project;'FIREBASE_CONFIG'=('{"projectId":"'+$project+'"}');
    'FIREBASE_CLI_DISABLE_UPDATE_CHECK'='1';'NO_UPDATE_NOTIFIER'='1';'FIREBASE_EMULATORS_PATH'=$cache;
    'FIRESTORE_EMULATOR_BINARY_PATH'=(Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar');
    'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled';'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'='pal-demo@demo-pal-package8-sdk14-transactions.iam.gserviceaccount.com'}
}
function Require-Sdk14SystemShell {
  $path='C:\Windows\System32\cmd.exe';$item=Get-Item -LiteralPath $path -Force
  if($item.PSIsContainer -or $item.FullName -cne $path -or $item.Length -ne 339968 -or
    ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
    $item.LinkType -notin @($null,'HardLink') -or
    (Get-OwnerSid $path) -cne 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -or
    (Hash-Of $path) -cne '15cd209c995b7d3009c91ca40892d5b8f1fb162f3e5f10716642ea278e8e0d7b'){throw 'SYSTEM_SHELL_PROVENANCE'}
}
function Get-Sdk14SystemEnvironment([string]$workspace){
  $value=Get-Sdk14Environment $workspace
  $value['PATH']=$value['PATH']+';C:\Windows\System32'
  $value['ComSpec']='C:\Windows\System32\cmd.exe'
  $value
}
function Get-Sdk14CliDiagnosticEnvironment([string]$workspace){
  $value=Get-Sdk14SystemEnvironment $workspace
  $value.Remove('FIRESTORE_EMULATOR_BINARY_PATH')
  $value
}
function Get-Sdk14ProcessResult([object]$value){
  if($null -eq $value){throw 'PROCESS_RESULT_INVALID'}
  $keys=@($value.PSObject.Properties.Name|Sort-Object)
  if(($keys -join '|') -cne 'ExitCode|StderrLength|StdoutLength'){throw 'PROCESS_RESULT_INVALID'}
  foreach($name in $keys){if($value.$name -isnot [int] -and $value.$name -isnot [long]){throw 'PROCESS_RESULT_INVALID'}}
  if($value.ExitCode -lt [int]::MinValue -or $value.ExitCode -gt [int]::MaxValue -or
    $value.StdoutLength -lt 0 -or $value.StdoutLength -gt 2097152 -or $value.StderrLength -lt 0 -or $value.StderrLength -gt 2097152){throw 'PROCESS_RESULT_INVALID'}
  [pscustomobject]@{state='RETURNED';exitCode=[int]$value.ExitCode;stdoutBytes=[long]$value.StdoutLength;stderrBytes=[long]$value.StderrLength}
}
function Test-Sdk14CliVersionResult([object]$value,[string]$text){
  try{
    $safe=Get-Sdk14ProcessResult $value
    return ($safe.exitCode -eq 0 -and $safe.stderrBytes -eq 0 -and $safe.stdoutBytes -le 4096 -and
      $text.Length -le 4096 -and $text.Trim() -ceq '14.11.0')
  }catch{return $false}
}
function Get-Sdk14OfflineTrace([string]$text){
  $invalid=[pscustomobject]@{phase='INVALID';valid=$false;complete=$false;failed=$false}
  $result=[pscustomobject]@{phase='NOT_OBSERVED';valid=$true;complete=$false;failed=$false}
  if($text.Length -gt 4096){return $invalid}
  if($text.Length -eq 0){return $result}
  $phases=@('ENTRY','IO_GUARDS','SOURCE_PINS','DEPENDENCY_PINS','FACADE_IMPORT','FACADE_CHECKS','ENDPOINT_IMPORT','CALLABLE_GUARDS',
    'GUARD_1','GUARD_2','GUARD_3','GUARD_4','GUARD_5','GUARD_6','GUARD_7')
  $lines=@($text.Replace("`r`n","`n").TrimEnd("`n").Split("`n"));$index=0
  for($i=0;$i -lt $lines.Count;$i++){
    $line=$lines[$i]
    if($index -lt $phases.Count -and $line -ceq ('P8_OFFLINE_PHASE='+$phases[$index])){
      $result.phase=$phases[$index];$index++;continue
    }
    if($i -eq $lines.Count-1 -and $index -eq $phases.Count -and $line -ceq 'P8_SDK14_OFFLINE_ARCHIVE_FACADE_AND_SEVEN_GUARDS_PASS'){
      $result.complete=$true;continue
    }
    if($i -eq $lines.Count-1 -and $index -gt 0 -and $line -ceq 'P8_SDK14_OFFLINE_CHECK_FAIL'){
      $result.failed=$true;continue
    }
    return $invalid
  }
  return $result
}
function Read-Sdk14OfflineTrace([string]$workspace){
  try{
    $path=Join-Path $workspace 'offline.stdout';$item=Get-Item -LiteralPath $path -Force
    if($item.PSIsContainer -or $null -ne $item.LinkType -or $item.FullName -cne $path -or
      $item.Directory.FullName -cne $workspace -or $item.Length -gt 4096 -or (Get-OwnerSid $path) -ne $currentSid){throw 'TRACE_FILE_INVALID'}
    Get-Sdk14OfflineTrace ([IO.File]::ReadAllText($path))
  }catch{[pscustomobject]@{phase='INVALID';valid=$false;complete=$false;failed=$false}}
}
function Get-Sdk14ProcessFailure([object]$record){
  $reason=if($record.Exception.Message -in @('PROCESS_START_FAILED','PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){$record.Exception.Message}else{'PROCESS_UNCLASSIFIED'}
  $kind=$record.Exception.GetType().Name
  if($kind -notin @('RuntimeException','MethodInvocationException','MethodException','ParameterBindingException','Win32Exception','InvalidOperationException','PropertyNotFoundException','ItemNotFoundException')){$kind='OTHER'}
  [pscustomobject]@{state='HELPER_FAILED';reason=$reason;kind=$kind}
}
function Write-Sdk14ProcessReceipt([string]$path,[object]$value){
  $body=($value|ConvertTo-Json -Depth 4)+"`n"
  $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$bytes=[Text.Encoding]::UTF8.GetBytes($body);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
function Invoke-Sdk14Process([string]$file,[string[]]$arguments,[string]$workingDirectory,[string]$prefix,[int]$timeoutMs,[long]$maximum,[hashtable]$environment){
  if($prefix -notin @('offline','node','cli','emulator','fixture-zero','fixture-23')){throw 'PROCESS_LABEL_INVALID'}
  $receipt=Join-Path $workingDirectory ($prefix+'.result.json')
  Require-Absent $receipt
  try{
    $value=Invoke-BoundedCapped $file $arguments $workingDirectory (Join-Path $workingDirectory ($prefix+'.stdout')) (Join-Path $workingDirectory ($prefix+'.stderr')) $timeoutMs $maximum $environment
    $safe=Get-Sdk14ProcessResult $value
  }catch{
    $safe=Get-Sdk14ProcessFailure $_
    Write-Sdk14ProcessReceipt $receipt $safe
    throw $safe.reason
  }
  Write-Sdk14ProcessReceipt $receipt $safe
  $value
}
function Test-Sdk14Evidence([string]$text,[int]$exitCode){
  if($exitCode -ne 0 -or $text.Length -gt 4194304){return $false}
  $summary=@([regex]::Matches($text,'(?m)^# (tests|pass|fail|skipped) [^\r\n]*')|ForEach-Object{$_.Value.Trim()})
  if(($summary -join '|') -cne '# tests 1|# pass 1|# fail 0|# skipped 0'){return $false}
  if([regex]::Matches($text,'(?m)^# P8_SDK14_FIXTURE_CLEANUP_PASS\s*$').Count -ne 1){return $false}
  if([regex]::Matches($text,'(?m)^ok 1 - actual Package 8 adapter is atomic under Firestore transactions\s*$').Count -ne 1){return $false}
  if($text -match '(?m)^not ok '){return $false}
  return $true
}
try{
  $registry=Join-Path $repo 'tools\package8-current-source-registry-validation.ps1'
  $registryItem=Get-Item -LiteralPath $registry -Force
  if($registryItem.PSIsContainer -or $null -ne $registryItem.LinkType -or $registryItem.FullName -cne $registry -or
    (Get-Acl -LiteralPath $registry).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $currentSid){throw 'HELPER_PROVENANCE'}
  if((Get-FileHash -LiteralPath $registry -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null
  $tree=[Management.Automation.Language.Parser]::ParseFile($registry,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'HELPER_PARSE'}
  # Only the pinned stream type and named definitions are evaluated, never runner main.
  $add=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Add-Type'},$false))
  if($add.Count -ne 1 -or $add[0].CommandElements.Count -ne 3 -or $add[0].CommandElements[1].ParameterName -cne 'TypeDefinition'){throw 'STREAM_TYPE'}
  if(-not ('PalBoundedWriteStream' -as [type])){Add-Type -TypeDefinition ($add[0].CommandElements[2].SafeGetValue())}
  $names=@('Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants',
    'Update-TrackedDescendants','Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl',
    'Require-ExactWorkspaceAcl','Initialize-SecureWorkspace')
  foreach($name in $names){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'HELPER_DEFINITION'}
    . ([scriptblock]::Create($found[0].Extent.Text))
  }
  $aclCommand=Get-Command 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  $jdkHelpers=Join-Path $repo 'tools\package9-factor-transaction-emulator-run.ps1'
  Require-OwnedFile $jdkHelpers 95721 '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8'
  $tree=[Management.Automation.Language.Parser]::ParseFile($jdkHelpers,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'JDK_HELPER_PARSE'}
  foreach($name in @('Get-TrustedAclModelReason','New-AclDiagnosticToken','Require-TrustedAcl')){
    $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
    if($found.Count -ne 1){throw 'JDK_HELPER_DEFINITION'}
    . ([scriptblock]::Create($found[0].Extent.Text))
  }
  $lockHelper=Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1'
  Require-OwnedFile $lockHelper 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
  . $lockHelper
  function Require-FixedPins {
    Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
    if(-not $ApprovedOfflineOnly){
    Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
    }
    if($ApprovedDemoRun -or $PreparationSelfTest){
    Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
    Require-OwnedFile (Join-Path $jdk 'receipt.json') 406 'b6787bbfc620fffc281db990da2579249c2d6e5ea80f85ddca7ae0faf676a472'
    Require-OwnedFile (Join-Path $jdk 'microsoft-jdk-21.0.12.1.zip') 201096952 '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'
    Require-OwnedFile $java 50016 '1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'
    Require-ExactWorkspaceAcl $jdk
    Require-TrustedAcl 'WORKSPACE' $jdk
    Require-TrustedAcl 'JDK_ROOT' (Join-Path $jdk 'jdk-21.0.12.1+1')
    Require-TrustedAcl 'BIN' (Split-Path $java -Parent)
    Require-TrustedAcl 'JAVA' $java
    }
    Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-sdk14-transactions.emulator.test.mjs') 11836 '3ce96a0fc6e3e8dd4675c6bd4c7a7da9ee7ada96655a5be2d5380a5e004a8ea3'
    Require-OwnedFile (Join-Path $repo 'firebase.package8.sdk14-emulator.json') 240 '553945d6d68a30a77cd1e9bf22e8204e1278b79c9e191599a9f40169431bad91'
    Require-OwnedFile (Join-Path $repo 'tests\package8-sdk14-offline-runtime.cjs') 5861 'fa472eb671a5e69d5e125e7aeb42419514a28295d73f50754cd901625156b576'
    Require-OwnedFile (Join-Path $repo 'firestore.rules') 15773 '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
    Require-OwnedFile (Join-Path $repo 'output\package8-sdk14-disabled-4cc931d\source.tgz') 46578 'e8f065697bb00ffcbd649d569a7d2b449eaca063401c5ede1b8bf0fc7c243a22'
    Require-OwnedFile (Join-Path $repo 'output\package8-sdk14-disabled-4cc931d\manifest.json') 4996 'c17753a4e16883e48c3b995986b4898388dba9e2b92529655e1ce4daea0c1578'
  }
  if($PreparationSelfTest){
    Require-Sdk14SystemShell
    if((Quote-WindowsArgument 'space path') -cne '"space path"'){throw 'QUOTE_SELFTEST'}
    $rows=@([pscustomobject]@{ProcessId=2;ParentProcessId=1},[pscustomobject]@{ProcessId=3;ParentProcessId=2},[pscustomobject]@{ProcessId=99;ParentProcessId=98})
    if((@(Resolve-Descendants $rows 1) -join ',') -cne '2,3'){throw 'TREE_SELFTEST'}
    $good="ok 1 - actual Package 8 adapter is atomic under Firestore transactions`n# P8_SDK14_FIXTURE_CLEANUP_PASS`n# tests 1`n# pass 1`n# fail 0`n# skipped 0`n"
    if(-not (Test-Sdk14Evidence $good 0)){throw 'EVIDENCE_SELFTEST'}
    foreach($bad in @($good.Replace('# P8_SDK14_FIXTURE_CLEANUP_PASS',''),$good.Replace('# fail 0','# fail 1'),
      $good.Replace('# skipped 0','# skipped 1'),($good+"# tests 2`n"),($good+"# P8_SDK14_FIXTURE_CLEANUP_PASS`n"),
      ($good+"not ok 2 - unexpected`n"),$good.Replace('ok 1 - actual','ok 1 - other'))){
      if(Test-Sdk14Evidence $bad 0){throw 'EVIDENCE_SELFTEST'}
    }
    if(Test-Sdk14Evidence $good 23){throw 'EVIDENCE_SELFTEST'}
    Require-FixedPins
    Write-Output 'P8_SDK14_LAUNCHER_PREPARATION_SELFTEST_PASS';exit 0
  }
  $stage='LOCK'
  $lock=New-RulesAffectedKeysRunLock (Join-Path $parent 'pal-rules-affected-keys-r01.lock') $parent
  $stage='ABSENCE';Require-Absent $root
  foreach($port in $ports){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'PORT_BUSY'}}
  $stage='TOOLS'
  Require-FixedPins
  if($ApprovedCliVersionOnly -or $ApprovedDemoRun){Require-Sdk14SystemShell}
  if($ApprovedDemoRun){foreach($path in @($jdk,(Join-Path $jdk 'jdk-21.0.12.1+1'),(Split-Path $java -Parent))){
    $item=Get-Item -LiteralPath $path -Force
    if(-not $item.PSIsContainer -or $null -ne $item.LinkType -or $item.FullName -cne $path){throw 'JAVA_LAYOUT'}
  }}
  $stage='SOURCE'
  $matrix=Join-Path $repo 'tests\security-emulator\package8-sdk14-transactions.emulator.test.mjs'
  $offline=Join-Path $repo 'tests\package8-sdk14-offline-runtime.cjs'
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $cache=Join-Path $root 'emulator-cache'
  New-Item -ItemType Directory -Path $cache -Force|Out-Null
  if($ApprovedDemoRun){
  Copy-Item -LiteralPath $jar -Destination (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar')
  Require-OwnedFile (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar') 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  Copy-Item -LiteralPath (Join-Path $repo 'firebase.package8.sdk14-emulator.json') -Destination (Join-Path $root 'firebase.json')
  Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination (Join-Path $root 'firestore.rules')
  }
  $environment=Get-Sdk14Environment $root
  if($ApprovedDemoRun){$environment=Get-Sdk14SystemEnvironment $root}
  if($ApprovedCliVersionOnly){
    $stage='CLI_VERSION_DIAGNOSTIC'
    $environment=Get-Sdk14CliDiagnosticEnvironment $root
    $version=Invoke-Sdk14Process $cli @('--version') $root 'cli' 60000 4096 $environment
    Write-Output ('P8_SDK14_CLI_RESULT=EXIT_'+$version.ExitCode+';STDOUT_'+$version.StdoutLength+';STDERR_'+$version.StderrLength)
    if(-not (Test-Sdk14CliVersionResult $version ([IO.File]::ReadAllText((Join-Path $root 'cli.stdout'))))){throw 'CLI_VERSION_OUTPUT_INVALID'}
  }else{
  $stage='OFFLINE_CHECK'
  $offlineCap=if($ApprovedOfflineOnly){4096}else{1024}
  $offlineInvoked=$true
  $checked=Invoke-Sdk14Process $node @($offline) $root 'offline' 15000 $offlineCap $environment
  Write-Output ('P8_SDK14_OFFLINE_RESULT=EXIT_'+$checked.ExitCode+';STDOUT_'+$checked.StdoutLength+';STDERR_'+$checked.StderrLength)
  if($checked.ExitCode -ne 0){throw 'OFFLINE_CHILD_NONZERO'}
  if($checked.StderrLength -ne 0){throw 'OFFLINE_STDERR_NONEMPTY'}
  $trace=Read-Sdk14OfflineTrace $root
  if(-not $trace.valid -or -not $trace.complete -or $trace.failed){throw 'OFFLINE_OUTPUT_INVALID'}
  if(-not $ApprovedOfflineOnly){
  $stage='VERSIONS'
  foreach($entry in @(@($node,'v22.23.2','node'),@($cli,'14.11.0','cli'))){
    $out=Join-Path $root ($entry[2]+'.stdout');$err=Join-Path $root ($entry[2]+'.stderr')
    $versionTimeout=if($entry[2] -ceq 'cli'){60000}else{15000}
    $versionEnvironment=if($entry[2] -ceq 'cli'){Get-Sdk14CliDiagnosticEnvironment $root}else{$environment}
    $version=Invoke-Sdk14Process $entry[0] @('--version') $root $entry[2] $versionTimeout 1024 $versionEnvironment
    if($version.ExitCode -ne 0 -or $version.StderrLength -ne 0 -or [IO.File]::ReadAllText($out).Trim() -cne $entry[1]){throw 'VERSION'}
  }
  $stage='EMULATOR'
  Require-OwnedFile (Join-Path $cache 'cloud-firestore-emulator-v1.19.8.jar') 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  $environment['FIRESTORE_EMULATOR_HOST']='127.0.0.1:8094'
  $command='"'+$node+'" --test --test-reporter=tap --test-concurrency=1 "'+$matrix+'"'
  $out=Join-Path $root 'emulator.stdout';$err=Join-Path $root 'emulator.stderr'
  $emulatorInvoked=$true
  $child=Invoke-Sdk14Process $cli @('emulators:exec','--project',$project,'--config',(Join-Path $root 'firebase.json'),'--only','firestore',$command) $root 'emulator' 180000 2097152 $environment
  $childReturned=$true
  $stage='EVIDENCE';$text=[IO.File]::ReadAllText($out)+"`n"+[IO.File]::ReadAllText($err)
  if(-not (Test-Sdk14Evidence $text $child.ExitCode)){throw 'MATRIX_EVIDENCE'}
  $stage='POSTCHECK'
  foreach($port in $ports){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'PORT_REMAINS'}}
  Require-OwnedFile $jar 63634791 '9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'
  }
  }
  $resultCode=0
}catch{
  if($_.Exception.Message -in @('PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$processUncertain=$true}
  if($_.Exception.Message -in @('PROCESS_START_FAILED','PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED','OFFLINE_CHILD_NONZERO','OFFLINE_STDERR_NONEMPTY','OFFLINE_OUTPUT_INVALID')){Write-Output ('P8_SDK14_PROCESS_REASON='+$_.Exception.Message)}
  Write-Output ('P8_SDK14_DEMO_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($offlineInvoked){$trace=Read-Sdk14OfflineTrace $root;Write-Output ('P8_SDK14_OFFLINE_PHASE='+$trace.phase)}
  if($emulatorInvoked){try{foreach($port in $ports){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'PORT_REMAINS'}}}catch{$portsFailed=$true}}
  if($null -ne $lock){
    if($portsFailed -or $processUncertain -or ($emulatorInvoked -and -not $childReturned)){$lock.Stream.Dispose();$releaseFailed=$true}
    else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$releaseFailed=$true}}
  }
}
if($portsFailed){Write-Output 'P8_SDK14_DEMO_FAIL|PORT_POSTCHECK|EVIDENCE_PRESERVED';exit 97}
if($releaseFailed){Write-Output 'P8_SDK14_DEMO_FAIL|LOCK_RELEASE|EVIDENCE_PRESERVED';exit 97}
if($resultCode -eq 0){if($ApprovedCliVersionOnly){Write-Output 'P8_SDK14_CLI_VERSION_DIAGNOSTIC_PASS|EVIDENCE_PRESERVED'}elseif($ApprovedOfflineOnly){Write-Output 'P8_SDK14_OFFLINE_DIAGNOSTIC_PASS|EVIDENCE_PRESERVED'}else{Write-Output 'P8_SDK14_DEMO_PASS|FIXTURE_CLEANUP_PASS|EVIDENCE_PRESERVED'}}
exit $resultCode
