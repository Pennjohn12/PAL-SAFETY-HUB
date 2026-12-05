param([switch]$ApprovedBrowserSdkImport,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedBrowserSdkImport -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_BROWSER_IMPORT_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-browser-sdk-smoke-r01'
$retained='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-browser-grpc-probe-r01'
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
  $entry=Join-Path $repo 'tools\package8-browser-sdk-smoke.mjs'
  Require-OwnedFile $entry 4078 '43163c233c417d61b64b16ab7c4ac9d286b26d77d8eabfaa1b0b5c8af08b8f7a'
  Require-OwnedFile (Join-Path $repo 'tests\security-emulator\package8-linked-field-browser-matrix.mjs') 10138 '508dec6eb5fbfef06a2adc9a0bd8bfe24ec47312260a67266f633d59c810d53a'
  Require-OwnedFile (Join-Path $repo 'tests\rules-affected-keys-fixture-ownership.mjs') 1063 '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $lock=[IO.File]::Open((Join-Path $root 'smoke.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'GCLOUD_PROJECT'='demo-pal-linked-field-browser-ownership';'GOOGLE_CLOUD_PROJECT'='demo-pal-linked-field-browser-ownership';
    'FIRESTORE_EMULATOR_HOST'='127.0.0.1:8096';'NO_UPDATE_NOTIFIER'='1'}
  $stage='IMPORT'
  $r=Invoke-Sdk14Process $node @($entry,'--approved-sdk-import-only') $root 'node' 30000 65536 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne
    'P8_BROWSER_SDK_IMPORT_PASS|NO_INITIALIZATION|NOT_RULES_COMPATIBILITY'){throw 'IMPORT_FAILED'}
  Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P8_BROWSER_SDK_IMPORT_SUPERVISED_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P8_BROWSER_SDK_IMPORT_SUPERVISED_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){
    Write-Output 'P8_BROWSER_SDK_IMPORT_SAFETY_UNCERTAIN';$code=97
  }
}finally{if($null -ne $lock){$lock.Dispose()}}
exit $code
