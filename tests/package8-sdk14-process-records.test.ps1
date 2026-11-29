$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$file=Join-Path $PSScriptRoot '..\tools\package8-sdk14-transaction-run.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'PARSE'}
foreach($name in @('Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Get-Sdk14OfflineTrace','Test-Sdk14CliVersionResult','Get-Sdk14Environment','Get-Sdk14SystemEnvironment','Get-Sdk14CliDiagnosticEnvironment')){
  $defs=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false))
  if($defs.Count -ne 1){throw 'DEFINITION'}
  . ([scriptblock]::Create($defs[0].Extent.Text))
}
foreach($code in @(0,23,-1073741502)){
  $record=Get-Sdk14ProcessResult ([pscustomobject]@{ExitCode=[int]$code;StdoutLength=[long]0;StderrLength=[long]0})
  if($record.state -cne 'RETURNED' -or $record.exitCode -ne $code -or $record.stdoutBytes -ne 0 -or $record.stderrBytes -ne 0){throw 'VALID_RESULT'}
}
foreach($bad in @($null,[pscustomobject]@{ExitCode='23';StdoutLength=0;StderrLength=0},
  [pscustomobject]@{ExitCode=0;StdoutLength=-1;StderrLength=0},[pscustomobject]@{ExitCode=0;StdoutLength=2097153;StderrLength=0},
  [pscustomobject]@{ExitCode=0;StdoutLength=0},[pscustomobject]@{ExitCode=0;StdoutLength=0;StderrLength=0;token='SENSITIVE_TEST_TOKEN'})){
  $denied=$false;try{$null=Get-Sdk14ProcessResult $bad}catch{$denied=$_.Exception.Message -ceq 'PROCESS_RESULT_INVALID'}
  if(-not $denied){throw 'INVALID_RESULT_ACCEPTED'}
}
foreach($token in @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','STREAM_DRAIN_FAILED','PROCESS_START_FAILED','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED')){
  try{throw $token}catch{$record=Get-Sdk14ProcessFailure $_}
  if($record.reason -cne $token -or $record.state -cne 'HELPER_FAILED'){throw 'KNOWN_REASON'}
}
try{throw 'SENSITIVE_TEST_TOKEN user@example.invalid private/path'}catch{$record=Get-Sdk14ProcessFailure $_}
if($record.reason -cne 'PROCESS_UNCLASSIFIED' -or ($record|ConvertTo-Json) -match 'SENSITIVE|example.invalid|private/path'){throw 'SENSITIVE_OUTPUT'}
$phases=@('ENTRY','IO_GUARDS','SOURCE_PINS','DEPENDENCY_PINS','FACADE_IMPORT','FACADE_CHECKS','ENDPOINT_IMPORT','CALLABLE_GUARDS',
  'GUARD_1','GUARD_2','GUARD_3','GUARD_4','GUARD_5','GUARD_6','GUARD_7')
$prefix=''
foreach($name in $phases){
  $prefix+='P8_OFFLINE_PHASE='+$name+"`n";$record=Get-Sdk14OfflineTrace $prefix
  if(-not $record.valid -or $record.complete -or $record.failed -or $record.phase -cne $name){throw 'VALID_PREFIX'}
  $failure=Get-Sdk14OfflineTrace ($prefix+"P8_SDK14_OFFLINE_CHECK_FAIL`n")
  if(-not $failure.valid -or -not $failure.failed -or $failure.phase -cne $name){throw 'VALID_FAILURE_PREFIX'}
}
$record=Get-Sdk14OfflineTrace ($prefix+"P8_SDK14_OFFLINE_ARCHIVE_FACADE_AND_SEVEN_GUARDS_PASS`n")
if(-not $record.valid -or -not $record.complete -or $record.failed){throw 'COMPLETE_TRACE'}
$record=Get-Sdk14OfflineTrace ''
if($record.phase -cne 'NOT_OBSERVED' -or $record.complete){throw 'EMPTY_TRACE'}
foreach($bad in @("P8_OFFLINE_PHASE=IO_GUARDS`n","P8_OFFLINE_PHASE=ENTRY`nP8_OFFLINE_PHASE=ENTRY`n",'SENSITIVE_TEST_TOKEN person@example.invalid',
  ($prefix+"P8_OFFLINE_PHASE=SENSITIVE_TEST_TOKEN`n"),($prefix+"P8_SDK14_OFFLINE_ARCHIVE_FACADE_AND_SEVEN_GUARDS_PASS`nextra`n"))){
  $record=Get-Sdk14OfflineTrace $bad
  if($record.valid -or $record.phase -cne 'INVALID' -or ($record|ConvertTo-Json) -match 'SENSITIVE|example.invalid'){throw 'INVALID_TRACE'}
}
$version=[pscustomobject]@{ExitCode=[int]0;StdoutLength=[long]9;StderrLength=[long]0}
if(-not (Test-Sdk14CliVersionResult $version "14.11.0`r`n")){throw 'CLI_VALID'}
foreach($text in @('','14.11.1','SENSITIVE_TOKEN person@example.invalid',"14.11.0`nextra",('x'*4097))){
  if(Test-Sdk14CliVersionResult $version $text){throw 'CLI_INVALID_TEXT'}
}
foreach($bad in @($null,[pscustomobject]@{ExitCode=23;StdoutLength=9;StderrLength=0},
  [pscustomobject]@{ExitCode=0;StdoutLength=9;StderrLength=1},[pscustomobject]@{ExitCode=0;StdoutLength=4097;StderrLength=0})){
  if(Test-Sdk14CliVersionResult $bad '14.11.0'){throw 'CLI_INVALID_RESULT'}
}
$java='C:\fixed-java\bin\java.exe';$node='C:\fixed-node\node.exe';$project='demo-pal-package8-sdk14-transactions'
$savedPath=$env:PATH
try{
  $env:PATH='SENSITIVE_INHERITED_PATH'
  $base=Get-Sdk14Environment 'C:\fixed-workspace'
  $cliEnvironment=Get-Sdk14CliDiagnosticEnvironment 'C:\fixed-workspace'
  $demoEnvironment=Get-Sdk14SystemEnvironment 'C:\fixed-workspace'
  if($demoEnvironment['FIREBASE_EMULATORS_PATH'] -cne 'C:\fixed-workspace\emulator-cache' -or
    $demoEnvironment['FIRESTORE_EMULATOR_BINARY_PATH'] -cne 'C:\fixed-workspace\emulator-cache\cloud-firestore-emulator-v1.19.8.jar'){throw 'CACHE_ISOLATION'}
  foreach($key in $base.Keys){
    $expected=if($key -in @('PATH','ComSpec')){$cliEnvironment[$key]}else{$base[$key]}
    if($demoEnvironment[$key] -cne $expected){throw 'DEMO_ENVIRONMENT_CHANGED'}
  }
  if($demoEnvironment.Count -ne $base.Count){throw 'DEMO_ENVIRONMENT_KEYS_CHANGED'}
  if($base['PATH'] -cne 'C:\fixed-java\bin;C:\fixed-node'){throw 'BASE_PATH_CHANGED'}
  if($cliEnvironment['PATH'] -cne 'C:\fixed-java\bin;C:\fixed-node;C:\Windows\System32' -or
    $cliEnvironment['ComSpec'] -cne 'C:\Windows\System32\cmd.exe'){throw 'CLI_PATH_INVALID'}
  if(($base.Keys|Where-Object {$_ -ne 'FIRESTORE_EMULATOR_BINARY_PATH'}|Sort-Object) -join '|' -cne (($cliEnvironment.Keys|Sort-Object) -join '|')){throw 'ENV_KEYS_CHANGED'}
  if($cliEnvironment.ContainsKey('FIRESTORE_EMULATOR_BINARY_PATH') -or -not $base.ContainsKey('FIRESTORE_EMULATOR_BINARY_PATH')){throw 'BINARY_OVERRIDE_SCOPE'}
  foreach($key in $base.Keys){if($key -notin @('PATH','ComSpec','FIRESTORE_EMULATOR_BINARY_PATH') -and $base[$key] -cne $cliEnvironment[$key]){throw 'ENV_VALUE_CHANGED'}}
  if(($cliEnvironment|ConvertTo-Json) -match 'SENSITIVE_INHERITED_PATH'){throw 'INHERITED_PATH_LEAK'}
}finally{$env:PATH=$savedPath}
Write-Output 'P8_SDK14_PROCESS_RECORD_MODELS_PASS'
