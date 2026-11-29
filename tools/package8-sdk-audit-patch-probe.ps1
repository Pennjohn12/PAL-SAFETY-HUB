param([switch]$ApprovedPatchProbe,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedPatchProbe -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_SDK_PATCH_PROBE_STOP|SPECIFIC_PATCH_PROBE_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk-audit-patch-probe-r01'
$historical='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-field-read-sdk14-r05'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$lock=$null;$code=1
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
  $stage='PINS'
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  $prepare=Join-Path $repo 'tools\package8-sdk-audit-patch-candidate.mjs'
  Require-OwnedFile $prepare 6163 'c73137080cabf75fe24a54a6d06edf9f0ff82eea79e2460c6564d4f673788ea1'
  Require-OwnedFile (Join-Path $repo 'tools\package8-isolated-sdk-restore-inputs.mjs') 7736 'c7eb788cea3d61b32e535dce5326aba33cfa17ec9fd6e2def50cf3f3c2f5256b'
  Require-ExactWorkspaceAcl $historical;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $lock=[IO.File]::Open((Join-Path $root 'restore.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('home','temp','appdata','localappdata','store','cache')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  foreach($name in @('empty.npmrc','empty-global.npmrc')){$f=[IO.File]::Open((Join-Path $root $name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$f.Dispose()}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'=$env:ComSpec;'PATH'=(Split-Path $node -Parent);
    'CI'='1';'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'XDG_CACHE_HOME'=(Join-Path $root 'cache');'NO_UPDATE_NOTIFIER'='1';'COREPACK_ENABLE_NETWORK'='0';
    'npm_config_userconfig'=(Join-Path $root 'empty.npmrc');'npm_config_globalconfig'=(Join-Path $root 'empty-global.npmrc');
    'npm_config_ignore_scripts'='true';'npm_config_fetch_retries'='0';'npm_config_audit'='false';'npm_config_fund'='false';
    'npm_config_verify_store_integrity'='true';'npm_config_registry'='https://registry.npmjs.org/';'PAL_SDK_RESTORE_EXECUTOR'='CONTROL_ROOM'}
  $stage='PREPARE_INPUTS'
  $r=Invoke-Sdk14Process $node @($prepare,'--prepare-patch-probe-approved') $root 'offline' 120000 2048 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'offline.stdout')).Trim() -cne 'P8_SDK_PATCH_PREPARE_PASS'){throw 'PREPARE'}
  $entry=Join-Path $root 'tool\bin\pnpm.mjs'
  Require-OwnedFile $entry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  Require-OwnedFile (Join-Path $root 'tool\dist\pnpm.mjs') 12911929 '43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989'
  Require-OwnedFile (Join-Path $root 'tool\package.json') 2349 '862525b82c79860ed1a196dd2e08d1543a444fc9118474a5c4f581644290d892'
  # Exact official manager file hashes/provenance fix version11.19.0; no extra
  # manager-version invocation. Candidate remains isolated and unadopted.
  $source=Join-Path $root 'source';$stage='PATCH_LOCK_RESOLUTION'
  $r=Invoke-Sdk14Process $node @($entry,'install','--lockfile-only','--no-frozen-lockfile','--ignore-scripts','--prod','--strict-peer-dependencies',
    '--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error','--registry','https://registry.npmjs.org/',
    '--store-dir',(Join-Path $root 'store'),'--cache-dir',(Join-Path $root 'cache'),'--dir',$source) $root 'node' 300000 2097152 $environment
  if($r.ExitCode -ne 0){throw 'LOCK_RESOLUTION'}
  $stage='CANDIDATE_LOCK_PREFLIGHT'
  if((Hash-Of (Join-Path $source 'package.json')) -cne 'd2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419' -or
    (Hash-Of (Join-Path $source 'pnpm-workspace.yaml')) -cne 'f7f8cecd461c9a1150b6dd1e13020daa8b0d786d45e01eb19803d498e29c567d'){throw 'CANDIDATE_INPUT_DRIFT'}
  $candidateLock=[IO.File]::ReadAllText((Join-Path $source 'pnpm-lock.yaml'))
  $integrities=([regex]::Matches($candidateLock,'resolution: \{integrity: sha512-')).Count
  if($candidateLock -match 'https?://|tarball:' -or $integrities -lt 1 -or $integrities -gt 700 -or
    ([regex]::Matches($candidateLock,'(?m)^\s+resolution:')).Count -ne $integrities){throw 'LOCK_SCOPE'}
  foreach($required in @('body-parser@2.4.0:','fast-uri@3.1.9:','qs@6.16.1:','firebase-admin@14.5.0:','firebase-functions@7.4.0:')){
    if(-not $candidateLock.Contains($required)){throw 'PATCH_TARGET'}
  }
  if($candidateLock -match 'body-parser@2\.[0-3]\.\d+['':(]|fast-uri@3\.1\.8['':(]|qs@6\.16\.0['':(]'){throw 'VULNERABLE_TARGET'}
  $source=Join-Path $root 'source';$stage='ONE_FROZEN_REGISTRY_INSTALL'
  $r=Invoke-Sdk14Process $node @($entry,'install','--frozen-lockfile','--ignore-scripts','--prod','--strict-peer-dependencies','--verify-store-integrity',
    '--fetch-retries=0','--pm-on-fail=error','--registry','https://registry.npmjs.org/','--store-dir',(Join-Path $root 'store'),
    '--cache-dir',(Join-Path $root 'cache'),'--dir',$source) $root 'cli' 300000 2097152 $environment
  if($r.ExitCode -ne 0){throw 'INSTALL'}
  $stage='ONE_PRODUCTION_AUDIT';$auditEnv=$environment.Clone();$auditEnv['npm_config_audit']='true'
  $r=Invoke-Sdk14Process $node @($entry,'audit','--prod','--json','--registry','https://registry.npmjs.org/','--dir',$source) $root 'fixture-zero' 90000 2097152 $auditEnv
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'AUDIT'}
  $stage='METADATA_AND_AUDIT_VALIDATION'
  $r=Invoke-Sdk14Process $node @($prepare,'--verify-patch-probe') $root 'fixture-23' 15000 2048 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'fixture-23.stdout')).Trim() -cne 'P8_SDK_PATCH_PROBE_VERIFY_PASS'){throw 'METADATA_AND_AUDIT_VALIDATION'}
  Require-ExactWorkspaceAcl $root;Require-ExactWorkspaceAcl $historical
  $code=0;Write-Output 'P8_SDK_PATCH_PROBE_PASS|NOT_ADOPTED|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P8_SDK_PATCH_PROBE_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){
    Write-Output 'P8_SDK_PATCH_PROBE_SAFETY_UNCERTAIN';$code=97
  }
}finally{if($null -ne $lock){$lock.Dispose()}}
exit $code
