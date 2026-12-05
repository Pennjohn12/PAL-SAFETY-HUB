# PREPARED ONLY: separately approved local layout repair, not an SDK retry.
# Restores only754 manifest-bound directory links and7 exact empty files.
# One300s owned worker/64KiB streams; no rollback, deletion or dependency install.
param([switch]$ApprovedP6RetainedLayoutRepair,[switch]$ApprovedP6PowerShellCandidate,[string]$Executor='',[string]$SourceSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedP6RetainedLayoutRepair -or -not $ApprovedP6PowerShellCandidate -or $Executor -cne 'CONTROL_ROOM' -or $SourceSha256 -cnotmatch '\A[a-f0-9]{64}\z'){Write-Output 'P6_LAYOUT_REPAIR_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}
if($PSCommandPath -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB\tools\package6-retained-layout-repair-run.ps1' -or (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SourceSha256){Write-Output 'P6_LAYOUT_REPAIR_STOP|SOURCE_PIN';exit 1}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p6-retained-layout-repair-r01'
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
  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  if([Environment]::ProcessPath -cne $hostFile){throw 'HOST_MISMATCH'}
  function Require-ReviewSources {
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-layout-repair-model.mjs') 5095 '9dd284a5e42ae07437592231e1e2b71351b22b8d92d1950c97370c1b1a732ae5'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-layout-repair-check.mjs') 5729 '32ff544021eff2c55832fa5d0ec09480449535283737a1750a4e2b5819cd4675'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-provider-source.mjs') 5658 '44e1344bfc70fb663fa9b13038fec5981a3a8d237b0cee316fefcc1c6a3f6572'
    Require-OwnedFile (Join-Path $repo 'tools\package6-provider-supervision-hooks.ps1') 2454 '16b391443eeef4f213a321d8968ef81e3c131f5253a9cb901b17525759ceee23'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-layout-repair-proof.ps1') 7898 'dee8d527556798184aecfaceb888ed80d9b04ae31100784cf0fd573b7c44cb34'
  }
  Require-ReviewSources
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package6-retained-layout-repair-proof.ps1') 7898 'dee8d527556798184aecfaceb888ed80d9b04ae31100784cf0fd573b7c44cb34' @('ConvertFrom-P6ProviderProcessReceipt','Confirm-P6ProviderProcessAbsent','Get-P6ProviderProofFailure','Get-P6ProviderObservedBudgetFailure','Invoke-P6ProviderProcessProof')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package6-provider-supervision-hooks.ps1') 2454 '16b391443eeef4f213a321d8968ef81e3c131f5253a9cb901b17525759ceee23' @('Update-TrackedDescendants','Stop-ExactTree')
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $attempt=[IO.File]::Open((Join-Path $root 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $attempt.WriteByte(1);$attempt.Flush($true)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'PAL_P6_PROVIDER_MODE'='NO_RPC'}
  $entry=Join-Path $repo 'tools\package6-retained-layout-repair-check.mjs'
  # One restoration worker only. No SDK phase or automatic retry.
  $stage='REPAIR';$phase='SOURCE'
  $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
  $proof=Invoke-P6ProviderProcessProof -Node $node -Arguments @($entry,'--approved-p6-retained-layout-repair') -Root $root -Phase $phase -Nonce $nonce -Environment $environment
  if([Text.Encoding]::UTF8.GetByteCount(($proof|ConvertTo-Json -Depth 4)) -gt 8192){throw 'P6_PROVIDER_RECEIPT_CAP'}
  Write-Sdk14ProcessReceipt (Join-Path $root 'source.process.json') $proof
  $failure=Get-P6ProviderProofFailure $proof;if($null -ne $failure){throw $failure}
  if($proof.Result.ExitCode -ne 0 -or $proof.Result.StderrLength -ne 0){throw 'P6_PROVIDER_PHASE_FAILED'}
  if([IO.File]::ReadAllText((Join-Path $root 'source.stdout')).Trim() -cne 'P6_LAYOUT_REPAIR_PASS|EMPTY_FILES_7|LINKS_754|SOURCE_FILES_3112|NO_SDK|CLOSURE_PASS'){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}

  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P6_LAYOUT_REPAIR_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P6_LAYOUT_REPAIR_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_START_FAILED','STREAM_DRAIN_FAILED','P6_PROVIDER_PROCESS_FAILED','P6_PROVIDER_PHASE_FAILED','P6_PROVIDER_QUALIFICATION_FAILED','P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN','P6_PROVIDER_BUDGET_INVALID')){Write-Output ('P6_PROVIDER_FAILURE_REASON|'+$_.Exception.Message)}
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN')){$code=97;Write-Output 'P6_PROVIDER_SDK_SAFETY_UNCERTAIN'}
}finally{if($null -ne $attempt){$attempt.Dispose()}}
exit $code
