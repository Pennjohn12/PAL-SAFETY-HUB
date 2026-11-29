param([switch]$ApprovedIsolatedBrowserProbe,[switch]$Worker,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedIsolatedBrowserProbe -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_BROWSER_PROBE_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($Worker){
  $supervised=$false
  try{
    $supervisorText=[Environment]::GetEnvironmentVariable('PAL_BROWSER_PROBE_SUPERVISOR_PID')
    if($supervisorText -cmatch '^[1-9][0-9]{0,9}$'){
      $self=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
      $parent=Get-CimInstance Win32_Process -Filter ('ProcessId='+$supervisorText) -ErrorAction Stop
      $supervised=$null -ne $parent -and $self.ParentProcessId -eq [long]$supervisorText -and
        $parent.ExecutablePath -ceq 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe' -and
        $parent.CommandLine -like '*package8-browser-sdk-isolated-probe.ps1*'
    }
  }catch{$supervised=$false}
  if(-not $supervised){Write-Output 'P8_BROWSER_PROBE_STOP|SUPERVISOR_REQUIRED';exit 1}
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$workspaceParent='C:\Users\JVPAN\AppData\Local\Temp'
$workspace=Join-Path $workspaceParent 'pal-p8-browser-grpc-probe-r01'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$python='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='BOOTSTRAP';$lockStream=$null;$uncertain=$false;$resultCode=1
function Require-BrowserProbePins {
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $python 107312 '7a4102b91959bb234507850ea584e1d31d300a6831b171e4aadc59ff592f0234'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-probe-inputs.py') 8813 '83c3b00367448c038f73cbe4b2ebed86c2decceda55cf1a4875b3bc4a228cc28'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-probe-audit.mjs') 3091 '3ece14418aa6abdf735d30080c2cb59536b05f582d2dc0bc9d256a91585acafa'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-advisory-check.mjs') 9530 'b270e714c568d548d88332bdabb2592147d3cc6133c69d762df4a65e4c84b3f6'
  Require-OwnedFile (Join-Path $repo 'tools\package8-browser-sdk-inventory.mjs') 5124 'a0a07e809d66486e822941f670d4d60377cf404222965263eabfde413a87320d'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\pnpm-lock.yaml') 31326 '5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0'
  Require-OwnedFile (Join-Path $repo 'functions-employee-link\pnpm-lock.yaml') 76272 '15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a'
  Require-OwnedFile (Join-Path $repo 'tools\package8-current-source-offline-validation.py') 11237 '49b6335c21cf94cb341c0efdfe51fef564dd4dc94d9d1a00c5d7a23ccbac2248'
  Require-OwnedFile (Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-11.19.0.tgz') 8776044 'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'
  Require-OwnedFile (Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-files.json') 130612 '2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'
}
function Invoke-BrowserProbeStep([string]$name,[string]$file,[string[]]$arguments,[int]$bound){
  if($name -cnotin @('prepare','version','resolve','verify-lock','audit','install','verify-installed')){throw 'STEP_LABEL'}
  Require-ExactWorkspaceAcl $workspace;Require-BrowserProbePins
  $directory=Join-Path (Join-Path $workspace 'stages') $name
  New-Item -ItemType Directory -Path $directory -ErrorAction Stop|Out-Null
  Invoke-Sdk14Process $file $arguments $directory 'cli' $bound 2097152 $environment
}
try{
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
  $stage='PINS';Require-BrowserProbePins;Require-Absent $workspace
  if(-not $Worker){
    $stage='SUPERVISOR'
    $supervisorRoot=Join-Path $workspaceParent 'pal-p8-browser-grpc-probe-supervisor-r01'
    Require-Absent $supervisorRoot;Initialize-SecureWorkspace $supervisorRoot
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $supervisorRoot $name)|Out-Null}
    $hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
    Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
    $outerEnvironment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'='C:\Windows\System32\cmd.exe';'PATH'=((Split-Path $hostFile -Parent)+';C:\Windows\System32');'CI'='1';
      'HOME'=(Join-Path $supervisorRoot 'home');'USERPROFILE'=(Join-Path $supervisorRoot 'home');'TEMP'=(Join-Path $supervisorRoot 'temp');'TMP'=(Join-Path $supervisorRoot 'temp');
      'APPDATA'=(Join-Path $supervisorRoot 'appdata');'LOCALAPPDATA'=(Join-Path $supervisorRoot 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $supervisorRoot 'home');
      'PAL_BROWSER_PROBE_SUPERVISOR_PID'=[string]$PID}
    $workerFile=Join-Path $repo 'tools\package8-browser-sdk-isolated-probe.ps1'
    $outer=Invoke-Sdk14Process $hostFile @('-NoProfile','-File',$workerFile,'-ApprovedIsolatedBrowserProbe','-Worker','-Executor','CONTROL_ROOM') $supervisorRoot 'cli' 480000 2097152 $outerEnvironment
    if($outer.ExitCode -eq 97){$uncertain=$true;throw 'PROCESS_UNCLASSIFIED'}
    if($outer.ExitCode -ne 0 -or $outer.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $supervisorRoot 'cli.stdout')).Trim() -cne 'P8_BROWSER_SDK_PROBE_PASS|NO_SDK_EXECUTION|EVIDENCE_AND_LOCK_PRESERVED'){throw 'WORKER_FAILED'}
    Write-Output 'P8_BROWSER_SDK_SUPERVISED_PROBE_PASS|NO_SDK_EXECUTION|EVIDENCE_AND_LOCK_PRESERVED';exit 0
  }
  $stage='WORKSPACE';Initialize-SecureWorkspace $workspace
  # One-use root and retained exclusive file; never release by deletion.
  $lockStream=[IO.File]::Open((Join-Path $workspace 'probe.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('stages','home','temp','appdata','localappdata','cache','store')){New-Item -ItemType Directory -Path (Join-Path $workspace $name)|Out-Null}
  foreach($name in @('empty.npmrc','empty-global.npmrc')){New-Item -ItemType File -Path (Join-Path $workspace $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'='C:\Windows\System32\cmd.exe';'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $workspace 'home');'USERPROFILE'=(Join-Path $workspace 'home');'TEMP'=(Join-Path $workspace 'temp');'TMP'=(Join-Path $workspace 'temp');
    'APPDATA'=(Join-Path $workspace 'appdata');'LOCALAPPDATA'=(Join-Path $workspace 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $workspace 'home');
    'XDG_CACHE_HOME'=(Join-Path $workspace 'cache');'NO_UPDATE_NOTIFIER'='1';'COREPACK_ENABLE_NETWORK'='0';'PYTHONDONTWRITEBYTECODE'='1';
    'npm_config_userconfig'=(Join-Path $workspace 'empty.npmrc');'npm_config_globalconfig'=(Join-Path $workspace 'empty-global.npmrc');
    'npm_config_ignore_scripts'='true';'npm_config_audit'='false';'npm_config_fund'='false';'npm_config_update_notifier'='false';
    'npm_config_fetch_retries'='0';'npm_config_verify_store_integrity'='true';'npm_config_registry'='https://registry.npmjs.org/'}
  $inputs=Join-Path $repo 'tools\package8-browser-sdk-probe-inputs.py';$source=Join-Path $workspace 'candidate'
  $stage='PREPARE';$r=Invoke-BrowserProbeStep 'prepare' $python @('-B',$inputs,'--prepare-approved-probe-root') 45000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'PREPARE'}
  $entry=Join-Path $workspace 'pnpm\bin\pnpm.mjs'
  Require-OwnedFile $entry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  Require-OwnedFile (Join-Path $workspace 'pnpm\dist\pnpm.mjs') 12911929 '43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989'
  $stage='VERSION';$r=Invoke-BrowserProbeStep 'version' $node @($entry,'--version') 15000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $workspace 'stages\version\cli.stdout')).Trim() -cne '11.19.0'){throw 'VERSION'}
  $common=@('--ignore-scripts','--ignore-pnpmfile','--strict-peer-dependencies','--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error',
    '--store-dir',(Join-Path $workspace 'store'),'--cache-dir',(Join-Path $workspace 'cache'),'--registry','https://registry.npmjs.org/','--dir',$source)
  $stage='RESOLVE';$r=Invoke-BrowserProbeStep 'resolve' $node (@($entry,'install','--lockfile-only','--no-frozen-lockfile')+$common) 120000
  if($r.ExitCode -ne 0){throw 'RESOLVE'}
  $stage='VERIFY_LOCK';$r=Invoke-BrowserProbeStep 'verify-lock' $python @('-B',$inputs,'--verify-resolved-lock') 15000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'VERIFY_LOCK'}
  $stage='FULL_GRAPH_AUDIT';$r=Invoke-BrowserProbeStep 'audit' $node @((Join-Path $repo 'tools\package8-browser-probe-audit.mjs'),'--approved-isolated-candidate-audit') 45000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'FULL_GRAPH_AUDIT'}
  $stage='FROZEN_INSTALL';$r=Invoke-BrowserProbeStep 'install' $node (@($entry,'install','--frozen-lockfile')+$common) 180000
  if($r.ExitCode -ne 0){throw 'FROZEN_INSTALL'}
  $stage='VERIFY_INSTALLED';$r=Invoke-BrowserProbeStep 'verify-installed' $python @('-B',$inputs,'--verify-installed-metadata') 15000
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'VERIFY_INSTALLED'}
  Require-ExactWorkspaceAcl $workspace;Require-BrowserProbePins;$resultCode=0
}catch{
  if($_.Exception.Message -cin @('PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  Write-Output ('P8_BROWSER_SDK_PROBE_FAIL|'+$stage+'|EVIDENCE_AND_LOCK_PRESERVED')
}finally{if($null -ne $lockStream){$lockStream.Dispose()}}
if($uncertain){Write-Output 'P8_BROWSER_SDK_PROBE_SAFETY_UNCERTAIN';exit 97}
if($resultCode -eq 0){Write-Output 'P8_BROWSER_SDK_PROBE_PASS|NO_SDK_EXECUTION|EVIDENCE_AND_LOCK_PRESERVED'}
exit $resultCode
