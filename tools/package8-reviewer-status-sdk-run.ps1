param([switch]$ApprovedReviewerStatusSdkCheck,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedReviewerStatusSdkCheck -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_REVIEWER_STATUS_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-reviewer-status-sdk-r01'
$retained='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-script-policy-3139c79-r03'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$python='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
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
  Require-OwnedFile $python 107312 '7a4102b91959bb234507850ea584e1d31d300a6831b171e4aadc59ff592f0234'
  $entry=Join-Path $repo 'tools\package8-reviewer-status-sdk-check.mjs'
  Require-OwnedFile $entry 11385 '8ee0f11476bfec3861e5dcd1f57448df10772839bd7b816f5fb462bb18b4116e'
  Require-OwnedFile (Join-Path $repo 'tools\package8-native-sdk-network-deny.mjs') 786 '07a68836b30bf4d6bdf4b3c87607437b6cbfd4f2bc40f972fcedd7421c0a31df'
  $builder=Join-Path $repo 'tools\package8-linked-field-candidate-source.py'
  Require-OwnedFile $builder 9589 '566770c67a0096e4845bf98483b4c0e1885124aed5fbb7dc7c23360c6333445b'
  Require-OwnedFile (Join-Path $repo 'PAL_CONTROL\PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json') 17785 'b199d27fb414788dd217c415e6ecd22c28a47880f4a26091410129aeb5f9c754'
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $lock=[IO.File]::Open((Join-Path $root 'sdk-check.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'GCLOUD_PROJECT'='demo-pal-reviewer-status-sdk';'GOOGLE_CLOUD_PROJECT'='demo-pal-reviewer-status-sdk';
    'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled';'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
    'FIREBASE_CONFIG'='{"projectId":"demo-pal-reviewer-status-sdk"}';'NO_UPDATE_NOTIFIER'='1'}
  $stage='SOURCE_COMPOSITION'
  $command="import importlib.util,json; s=importlib.util.spec_from_file_location('candidate',r'$builder'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); f,r=m.build_candidate(include_assignment_status=True); print(json.dumps({'files':{k:v.decode('utf8') for k,v in f.items()},'manifest':r}))"
  $r=Invoke-Sdk14Process $python @('-I','-B','-c',$command) $root 'offline' 10000 1048576 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'SOURCE_COMPOSITION_FAILED'}
  $stage='SDK_COMPOSITION'
  $r=Invoke-Sdk14Process $node @($entry,'--approved-reviewer-status-sdk') $root 'node' 30000 65536 $environment
  if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne
    'P8_REVIEWER_STATUS_SDK_PASS|ELEVEN_DISABLED_EXPORTS|NO_REQUEST_ATTEMPTS|APP_DISPOSED'){throw 'SDK_CHECK_FAILED'}
  Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P8_REVIEWER_STATUS_SDK_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P8_REVIEWER_STATUS_SDK_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID')){
    Write-Output 'P8_REVIEWER_STATUS_SDK_SAFETY_UNCERTAIN';$code=97
  }
}finally{if($null -ne $lock){$lock.Dispose()}}
exit $code
