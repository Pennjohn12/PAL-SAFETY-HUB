param([switch]$ApprovedP6ReviewSdkCheck,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedP6ReviewSdkCheck -or $Executor -cne 'CONTROL_ROOM'){Write-Output 'P6_REVIEW_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p6-review-callable-sdk-r01'
$retained='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-sdk-audit-patch-probe-r01'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stage='HELPERS';$attempt=$null;$code=1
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
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  if([Environment]::ProcessPath -cne $hostFile){throw 'HOST_MISMATCH'}
  function Require-ReviewSources {
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-sdk-check.mjs') 5166 'dfa537eadda514732dd6a1f22c42340cdcc932b702f86617689e87ac4535ad71'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-sdk-qualifier.mjs') 3266 '0fde429b561db8bddd899f3d583b486b3a7ef4859fbe7f84c6a7ca38ff2dbf3b'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-callable-source.mjs') 2354 '2a141ebdda271206710be433275b175e749f496683db681f2d031760ce74b75e'
  Require-OwnedFile (Join-Path $repo 'functions\sensitive-payroll-review-callable-candidate.js') 3001 'f77e8b682d9c00f9a49cca9f5e7c48b381a476eecf8178434e20c67f4ffbcc91'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-flow-source.mjs') 7938 'cccc44d7d1468384bc9e4b517dc4fb70733d6b1f287e4aada62e6a3944646122'
  Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-flow-candidate.mjs') 5958 'd1afc4dd4291ff3f4c2398d01569485dc89d31c508cfeb05f3a9954d520d1486'
  Require-OwnedFile (Join-Path $repo 'tools\package6-sensitive-separation-candidate.mjs') 10681 'baab0dfcc2042fd06d96f83a6b58b6114406265e5697b904b4df0fc4117a7301'
  Require-OwnedFile (Join-Path $repo 'tools\package8-legacy-incident-candidate.mjs') 6140 'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a'
  Require-OwnedFile (Join-Path $repo 'tools\package8-legacy-backend-source.mjs') 5373 '71e2ecdde109eb77357433e572f14869fc216abae91dad8e1cd52ab2256066d7'
  Require-OwnedFile (Join-Path $repo 'tools\package8-native-sdk-network-deny.mjs') 786 '07a68836b30bf4d6bdf4b3c87607437b6cbfd4f2bc40f972fcedd7421c0a31df'
  Require-OwnedFile (Join-Path $repo 'tools\package8-server-pending-sdk-check.mjs') 8843 '7201da722c9c29d3794e19226ab81fcc638c1853ff99f19e04bb0100977dcd64'
  }
  Require-ReviewSources
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $attempt=[IO.File]::Open((Join-Path $root 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $attempt.WriteByte(1);$attempt.Flush($true)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'GCLOUD_PROJECT'='demo-pal-p6-review-sdk';'GOOGLE_CLOUD_PROJECT'='demo-pal-p6-review-sdk';'PAL_P6_REVIEW_SDK_MODE'='disabled';
    'FIREBASE_CONFIG'='{"projectId":"demo-pal-p6-review-sdk"}';'NO_UPDATE_NOTIFIER'='1'}
  $entry=Join-Path $repo 'tools\package6-payroll-review-sdk-check.mjs'
  $stage='SOURCE'
  $r=Invoke-Sdk14Process $node @($entry,'--source-only') $root 'offline' 10000 1048576 $environment
  if($r.ExitCode -eq 97){throw 'PROCESS_RESULT_INVALID'}
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'SOURCE_FAILED'}
  $stage='SDK'
  $r=Invoke-Sdk14Process $node @($entry,'--approved-p6-review-sdk') $root 'node' 30000 65536 $environment
  if($r.ExitCode -eq 97){throw 'PROCESS_RESULT_INVALID'}
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne 'P6_REVIEW_SDK_PASS|ONE_DISABLED_ROUTE|NO_APP_INIT|NO_REQUEST_ATTEMPTS'){throw 'SDK_FAILED'}
  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P6_REVIEW_SDK_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P6_REVIEW_SDK_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){$code=97;Write-Output 'P6_REVIEW_SDK_SAFETY_UNCERTAIN'}
}finally{if($null -ne $attempt){$attempt.Dispose()}}
exit $code

