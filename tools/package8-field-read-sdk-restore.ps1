param([switch]$ApprovedOfflineRestore,[switch]$ApprovedPolicyCacheRestore,[switch]$PreparationSelfTest,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if((@($ApprovedOfflineRestore,$ApprovedPolicyCacheRestore,$PreparationSelfTest).Where({$_}).Count -ne 1) -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_FIELD_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
if($ApprovedOfflineRestore){
  Write-Output 'P8_FIELD_SDK_STOP|OFFLINE_FETCH_REVIEW_REQUIRED';exit 1
}
if($ApprovedPolicyCacheRestore){
  Write-Output 'P8_FIELD_SDK_STOP|R05_APPROVAL_CONSUMED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$parent='C:\Users\JVPAN\AppData\Local\Temp';$root=Join-Path $parent 'pal-p8-field-read-sdk14-r05'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$python='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$currentSid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$uncertain=$false;$releaseFailed=$false;$resultCode=1
function Get-SdkRestoreNodeOptions([string]$guardPath){
  return ('--require "'+$guardPath.Replace('\','/')+'"')
}
try{
  # Bootstrap only the pinned definition importer; never execute its runner main.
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
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package8-sdk14-transaction-run.ps1') 21128 '330dfc4267c5d517c483473205ac2219f22ae60598a0b173ad1097f7f4f9a908' @(
    'Get-Sdk14ProcessResult','Get-Sdk14ProcessFailure','Write-Sdk14ProcessReceipt','Invoke-Sdk14Process')
  $lockHelper=Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1'
  Require-OwnedFile $lockHelper 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
  . $lockHelper
  $stage='PINS'
  Require-OwnedFile 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b\state\cache\lockfile-verified.jsonl' 1150 '6a01fa95fe82319cef0bd2be176190bd4be8dda575428a91d8a5eda2b18e2ab9'
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  # Current desktop-configured bundle26.1020.11348, Python3.12.14; not the old probe runtime.
  Require-OwnedFile $python 107312 '7a4102b91959bb234507850ea584e1d31d300a6831b171e4aadc59ff592f0234'
  $prepare=Join-Path $repo 'tools\package8-field-read-sdk-prepare.py'
  Require-OwnedFile $prepare 7414 '3cc0245b009bfc17fb0e5f8961c0acc9b9f17750103855808ee1f006955f949a'
  $guard=Join-Path $repo 'tests\package8-field-read-sdk-network-guard.cjs'
  Require-OwnedFile $guard 1069 'd242b9fdcfdb54202ab37d83ddfbcb83ca160dea6f8368a81f95c7b802c888a0'
  $smoke=Join-Path $repo 'tests\package8-field-read-sdk-smoke.cjs'
  Require-OwnedFile $smoke 1298 'cfc6f31c7e64239a9b47c74da70808511fce378e1f242b17125ac61fc29cba58'
  if($PreparationSelfTest){
    if((Get-SdkRestoreNodeOptions 'C:\controlled space\guard.cjs') -cne '--require "C:/controlled space/guard.cjs"'){throw 'NODE_OPTIONS_MODEL'}
    Write-Output 'P8_FIELD_SDK_RESTORE_PREPARATION_PASS';exit 0
  }
  $stage='LOCK';$lock=New-RulesAffectedKeysRunLock (Join-Path $parent 'pal-rules-affected-keys-r01.lock') $parent
  $stage='ABSENCE';Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  foreach($name in @('home','temp','appdata','localappdata','cache')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'=$env:ComSpec;'CI'='1';
    'PATH'=(Split-Path $node -Parent);'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');
    'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');
    'XDG_CONFIG_HOME'=(Join-Path $root 'home');'XDG_CACHE_HOME'=(Join-Path $root 'cache');'NO_UPDATE_NOTIFIER'='1';
    'npm_config_ignore_scripts'='true';'npm_config_audit'='false';'npm_config_fund'='false';'npm_config_fetch_retries'='0';
    'npm_config_verify_store_integrity'='true';'npm_config_registry'='https://registry.invalid/';
    'npm_config_userconfig'=(Join-Path $root 'empty.npmrc');'npm_config_globalconfig'=(Join-Path $root 'empty-global.npmrc');
    'COREPACK_ENABLE_NETWORK'='0';'PYTHONDONTWRITEBYTECODE'='1';'NODE_OPTIONS'=(Get-SdkRestoreNodeOptions $guard)}
  $stage='COPY_CACHE_AND_TOOL'
  $p=Invoke-Sdk14Process $python @('-B',$prepare,'--prepare-exact-secured-root') $root 'offline' 180000 2048 $environment
  if($p.ExitCode -ne 0 -or $p.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'offline.stdout')).Trim() -cne 'P8_FIELD_SDK_PREPARE_PASS'){throw 'PREPARE'}
  $entry=Join-Path $root 'payload\tools\pnpm\bin\pnpm.mjs'
  Require-OwnedFile $entry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  Require-OwnedFile (Join-Path $root 'payload\tools\pnpm\dist\pnpm.mjs') 12911929 '43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989'
  $stage='MANAGER_VERSION'
  $p=Invoke-Sdk14Process $node @($entry,'--version') $root 'node' 15000 1024 $environment
  if($p.ExitCode -ne 0 -or $p.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne '11.19.0'){throw 'VERSION'}
  $stage='ONE_OFFLINE_INSTALL'
  $source=Join-Path $root 'payload\functions-employee-link'
  $p=Invoke-Sdk14Process $node @($entry,'install','--offline','--frozen-lockfile','--ignore-scripts','--prod','--strict-peer-dependencies',
    '--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error','--store-dir',(Join-Path $root 'store'),
    '--cache-dir',(Join-Path $root 'cache'),'--dir',$source) $root 'cli' 180000 2097152 $environment
  if($p.ExitCode -ne 0){throw 'OFFLINE_INSTALL'}
  $stage='VERIFY_INPUTS'
  $p=Invoke-Sdk14Process $python @('-B',$prepare,'--verify-exact-installed-inputs') $root 'fixture-zero' 15000 2048 $environment
  if($p.ExitCode -ne 0 -or $p.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'fixture-zero.stdout')).Trim() -cne 'P8_FIELD_SDK_VERIFY_PASS'){throw 'VERIFY'}
  $stage='OFFLINE_IMPORT'
  $p=Invoke-Sdk14Process $node @($smoke) $root 'fixture-23' 15000 2048 $environment
  if($p.ExitCode -ne 0 -or $p.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'fixture-23.stdout')).Trim() -cne 'P8_FIELD_SDK_OFFLINE_IMPORT_PASS'){throw 'SDK_IMPORT'}
  $resultCode=0
}catch{
  if($_.Exception.Message -in @('PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','PROCESS_UNCLASSIFIED')){$uncertain=$true}
  Write-Output ('P8_FIELD_SDK_RESTORE_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
}finally{
  if($null -ne $lock){
    if($uncertain){$lock.Stream.Dispose();$releaseFailed=$true}
    else{try{$null=Remove-OwnedRulesAffectedKeysRunLock $lock $parent $currentSid}catch{$releaseFailed=$true}}
  }
}
if($releaseFailed){Write-Output 'P8_FIELD_SDK_RESTORE_FAIL|LOCK_RETAINED|EVIDENCE_PRESERVED';exit 97}
if($resultCode -eq 0){Write-Output 'P8_FIELD_SDK_OFFLINE_RESTORE_PASS|EVIDENCE_PRESERVED'}
exit $resultCode
