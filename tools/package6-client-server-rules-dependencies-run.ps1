param([switch]$ApprovedSameVersionDependencies,[switch]$Worker,[string]$Executor='',[string]$ExpectedSourceHash='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedSameVersionDependencies -or $Executor -cne 'CONTROL_ROOM' -or $ExpectedSourceHash -cnotmatch '^[a-f0-9]{64}$'){
  Write-Output 'P6_SAME_VERSION_DEPENDENCIES_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$workspaceParent='C:\Users\JVPAN\AppData\Local\Temp'
$workspace=Join-Path $workspaceParent 'pal-p6-same-version-sdk-r01'
$supervisorRoot=Join-Path $workspaceParent 'pal-p6-same-version-sdk-supervisor-r01'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$workerFile=Join-Path $repo 'tools\package6-client-server-rules-dependencies-run.ps1'
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='BOOTSTRAP';$lockStream=$null;$uncertain=$false;$resultCode=1
function Require-P6DependencyPins {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  if((Get-FileHash -LiteralPath $workerFile -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSourceHash){throw 'SUPERVISOR_SOURCE_CHANGED'}
  Require-OwnedFile (Join-Path $repo 'tools\package6-client-server-rules-run-proposal.mjs') 17182 '32df1e88c47bd0ae2bfee2ae2fe772972ffa64da818649d4c92bc027dd570965'
  Require-OwnedFile (Join-Path $repo 'tools\package6-client-server-rules-dependencies.mjs') 9976 'ceb942e485c18bdf476c4cec889cfcfc2b97c2bb5daf615f4b6e8a6cef0d3df9'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-advisory-check.mjs') 9530 'b270e714c568d548d88332bdabb2592147d3cc6133c69d762df4a65e4c84b3f6'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-inventory.mjs') 5124 'a0a07e809d66486e822941f670d4d60377cf404222965263eabfde413a87320d'
  Require-OwnedFile (Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-11.19.0.tgz') 8776044 'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'
  Require-OwnedFile (Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-files.json') 130612 '2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'
}
function Invoke-P6DependencyStep([string]$name,[string[]]$arguments,[int]$bound){
  if($name -cnotin @('prepare','version','audit','install','verify-installed')){throw 'STEP_LABEL'}
  Require-ExactWorkspaceAcl $workspace;Require-P6DependencyPins
  $directory=Join-Path (Join-Path $workspace 'stages') $name
  New-Item -ItemType Directory -Path $directory -ErrorAction Stop|Out-Null
  Invoke-Sdk14Process $node $arguments $directory 'cli' $bound 2097152 $environment
}
try{
  if($PSCommandPath -cne $workerFile -or (Get-FileHash -LiteralPath $workerFile -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSourceHash){throw 'SUPERVISOR_SOURCE_CHANGED'}
  if($Worker){
    $supervisorText=[Environment]::GetEnvironmentVariable('PAL_P6_DEPENDENCY_SUPERVISOR_PID')
    if($supervisorText -cnotmatch '^[1-9][0-9]{0,9}$'){throw 'SUPERVISOR_REQUIRED'}
    $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
    $parent=Get-CimInstance Win32_Process -Filter ('ProcessId='+$supervisorText) -ErrorAction Stop
    if($null -eq $parent -or $self.ParentProcessId -ne [long]$supervisorText -or $parent.ExecutablePath -cne $hostFile -or
      $parent.CommandLine -notlike '*package6-client-server-rules-dependencies-run.ps1*'){throw 'SUPERVISOR_REQUIRED'}
  }
  $loader=Join-Path $repo 'tools\package8-field-read-transaction-run.ps1';$item=Get-Item -LiteralPath $loader -Force
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.Length -ne 16163 -or $item.FullName -cne $loader -or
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
  $stage='PINS';Require-P6DependencyPins;Require-Absent $workspace
  if(-not $Worker){
    $stage='SUPERVISOR';Require-Absent $supervisorRoot;Initialize-SecureWorkspace $supervisorRoot
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $supervisorRoot $name)|Out-Null}
    $outerEnvironment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'='C:\Windows\System32\cmd.exe';'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $supervisorRoot 'home');'USERPROFILE'=(Join-Path $supervisorRoot 'home');'TEMP'=(Join-Path $supervisorRoot 'temp');'TMP'=(Join-Path $supervisorRoot 'temp');
      'APPDATA'=(Join-Path $supervisorRoot 'appdata');'LOCALAPPDATA'=(Join-Path $supervisorRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $supervisorRoot 'home');
      'PAL_P6_DEPENDENCY_SUPERVISOR_PID'=[string]$PID}
    $outer=Invoke-Sdk14Process $hostFile @('-NoProfile','-File',$workerFile,'-ApprovedSameVersionDependencies','-Worker','-Executor','CONTROL_ROOM','-ExpectedSourceHash',$ExpectedSourceHash) $supervisorRoot 'cli' 480000 2097152 $outerEnvironment
    if($outer.ExitCode -eq 97){$uncertain=$true;throw 'PROCESS_UNCLASSIFIED'}
    if($outer.ExitCode -ne 0 -or $outer.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $supervisorRoot 'cli.stdout')).Trim() -cne 'P6_SAME_VERSION_DEPENDENCIES_PASS|NO_SDK_EXECUTION|EVIDENCE_PRESERVED'){throw 'WORKER_FAILED'}
    Write-Output 'P6_SAME_VERSION_DEPENDENCIES_SUPERVISOR_PASS|NO_SDK_EXECUTION|EVIDENCE_PRESERVED';exit 0
  }
  $stage='WORKSPACE';Initialize-SecureWorkspace $workspace
  $lockStream=[IO.File]::Open((Join-Path $workspace 'one-attempt.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('stages','home','temp','appdata','localappdata','cache','store')){New-Item -ItemType Directory -Path (Join-Path $workspace $name)|Out-Null}
  foreach($name in @('empty.npmrc','empty-global.npmrc')){New-Item -ItemType File -Path (Join-Path $workspace $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'='C:\Windows\System32\cmd.exe';'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $workspace 'home');'USERPROFILE'=(Join-Path $workspace 'home');'TEMP'=(Join-Path $workspace 'temp');'TMP'=(Join-Path $workspace 'temp');
    'APPDATA'=(Join-Path $workspace 'appdata');'LOCALAPPDATA'=(Join-Path $workspace 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $workspace 'home');
    'XDG_CACHE_HOME'=(Join-Path $workspace 'cache');'NO_UPDATE_NOTIFIER'='1';'COREPACK_ENABLE_NETWORK'='0';
    'npm_config_userconfig'=(Join-Path $workspace 'empty.npmrc');'npm_config_globalconfig'=(Join-Path $workspace 'empty-global.npmrc');
    'npm_config_ignore_scripts'='true';'npm_config_audit'='false';'npm_config_fund'='false';'npm_config_update_notifier'='false';
    'npm_config_fetch_retries'='0';'npm_config_verify_store_integrity'='true';'npm_config_registry'='https://registry.npmjs.org/';
    'PAL_P6_SAME_VERSION_DEPENDENCIES'='ONE_APPROVED_R01';'PAL_P6_DEPENDENCY_WORKER_PID'=[string]$PID}
  $helper=Join-Path $repo 'tools\package6-client-server-rules-dependencies.mjs';$source=Join-Path $workspace 'candidate'
  $stage='PREPARE';$r=Invoke-P6DependencyStep 'prepare' @($helper,'--prepare') 45000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'PREPARE'}
  $entry=Join-Path $workspace 'pnpm\bin\pnpm.mjs'
  Require-OwnedFile $entry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  Require-OwnedFile (Join-Path $workspace 'pnpm\dist\pnpm.mjs') 12911929 '43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989'
  $stage='VERSION';$r=Invoke-P6DependencyStep 'version' @($entry,'--version') 15000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $workspace 'stages\version\cli.stdout')).Trim() -cne '11.19.0'){throw 'VERSION'}
  $stage='AUDIT';$r=Invoke-P6DependencyStep 'audit' @($helper,'--audit') 45000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'AUDIT'}
  $common=@('--ignore-scripts','--ignore-pnpmfile','--strict-peer-dependencies','--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error',
    '--store-dir',(Join-Path $workspace 'store'),'--cache-dir',(Join-Path $workspace 'cache'),'--registry','https://registry.npmjs.org/','--dir',$source)
  $stage='INSTALL';$r=Invoke-P6DependencyStep 'install' (@($entry,'install','--frozen-lockfile')+$common) 180000
  if($r.ExitCode -ne 0){throw 'INSTALL'}
  $stage='VERIFY_INSTALLED';$r=Invoke-P6DependencyStep 'verify-installed' @($helper,'--verify-installed') 60000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'VERIFY_INSTALLED'}
  Require-ExactWorkspaceAcl $workspace;Require-P6DependencyPins;$resultCode=0
}catch{
  if($_.Exception.Message -cin @('PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  Write-Output ('P6_SAME_VERSION_DEPENDENCIES_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{if($null -ne $lockStream){$lockStream.Dispose()}}
if($uncertain){Write-Output 'P6_SAME_VERSION_DEPENDENCIES_SAFETY_UNCERTAIN';exit 97}
if($resultCode -eq 0){Write-Output 'P6_SAME_VERSION_DEPENDENCIES_PASS|NO_SDK_EXECUTION|EVIDENCE_PRESERVED'}
exit $resultCode
