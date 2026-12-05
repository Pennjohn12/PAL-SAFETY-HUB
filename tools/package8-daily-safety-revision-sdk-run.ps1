param([switch]$ApprovedDailySafetyRevisionSdkCheck,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedDailySafetyRevisionSdkCheck -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_DAILY_REVISION_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-daily-revision-sdk-r01'
$retained='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk-audit-patch-probe-r01'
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
  $entry=Join-Path $repo 'tools\package8-daily-safety-revision-sdk-check.mjs'
  Require-OwnedFile $entry 9261 '8ee7da5dae9ef77945403edcf978b50a63593f749fec8b554e459c6cba7e3bc5'
  Require-OwnedFile (Join-Path $repo 'tools\package8-native-sdk-network-deny.mjs') 786 '07a68836b30bf4d6bdf4b3c87607437b6cbfd4f2bc40f972fcedd7421c0a31df'
  $builder=Join-Path $repo 'tools\package8-daily-safety-revision-source.mjs'
  Require-OwnedFile $builder 6544 'addf80f17e8e7d07f69417c15ba5ad0c64ee5e46df0319f6b2408ef2bce9284c'
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json') 27443 '5ea90b303281010aab925662f8a7ad74a1a44ee247c411117180b566a996e91d'
  Require-OwnedFile (Join-Path $repo 'tools\package8-daily-safety-revision-sdk-qualifier.mjs') 3952 '090951fa0cbe841f4d61dad96b18cb2e748deb21f0a7918f56e56fd990e06a10'
  Require-OwnedFile (Join-Path $repo 'tools\package8-server-pending-sdk-qualifier.mjs') 5513 '53d560b97502d6cfb5fbbb145c00fff4333d3d054a851cd9b71b134cffe78f32'
  Require-OwnedFile 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-ordinary-history-sdk-r01\offline.stdout' 371093 '5dd117b6e81ce4329e17afc6f2802e007dcd5c89bf258629f39ff14605e7ec1b'
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $lock=[IO.File]::Open((Join-Path $root 'sdk-check.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'GCLOUD_PROJECT'='demo-pal-daily-revision-sdk';'GOOGLE_CLOUD_PROJECT'='demo-pal-daily-revision-sdk';
    'METADATA_SERVER_DETECTION'='none';'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled';'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
    'FIREBASE_CONFIG'='{"projectId":"demo-pal-daily-revision-sdk"}';'NO_UPDATE_NOTIFIER'='1'}
  $stage='SOURCE_COMPOSITION'
  $r=Invoke-Sdk14Process $node @($builder,'--emit-daily-revision-source') $root 'offline' 10000 1048576 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'SOURCE_COMPOSITION_FAILED'}
  $stage='SDK_COMPOSITION'
  $r=Invoke-Sdk14Process $node @($entry,'--approved-daily-revision-sdk') $root 'node' 30000 65536 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne
    'P8_DAILY_REVISION_SDK_PASS|SEVENTEEN_DISABLED_EXPORTS|EIGHT_DISABLED_METHODS|NO_REQUEST_ATTEMPTS|APP_DISPOSED'){throw 'SDK_CHECK_FAILED'}
  Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P8_DAILY_REVISION_SDK_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P8_DAILY_REVISION_SDK_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){
    Write-Output 'P8_DAILY_REVISION_SDK_SAFETY_UNCERTAIN';$code=97
  }
}finally{if($null -ne $lock){$lock.Dispose()}}
exit $code
