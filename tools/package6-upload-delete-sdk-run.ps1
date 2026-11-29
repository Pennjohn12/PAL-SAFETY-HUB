# ONE-RUN TOOL-ADOPTION CANDIDATE: reviewed cache-only Windows trust status0;
# requires explicit separate runtime-candidate approval, not inherited permission.
# SOURCE-ONLY upload adaptation of reviewed r04 supervisor SHA ce87bee9c7d86fad619f9b2915126a6b75a2f05012107f6781cc0ee1a41eb65c.
# PREPARED ONLY. Requires a NEW explicit approval including synthetic memory-only
# key generation, fresh upload r01 root and120s/30s budgets with bounded probes.
param([switch]$ApprovedP6UploadDeleteSdkCheck,[switch]$ApprovedP6PowerShellCandidate,[switch]$ApprovedP6RetainedSourceIdentity,[string]$Executor='',[string]$SourceSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedP6UploadDeleteSdkCheck -or -not $ApprovedP6PowerShellCandidate -or -not $ApprovedP6RetainedSourceIdentity -or $Executor -cne 'CONTROL_ROOM' -or $SourceSha256 -cnotmatch '\A[a-f0-9]{64}\z'){Write-Output 'P6_UPLOAD_DELETE_SDK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}
if($PSCommandPath -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB\tools\package6-upload-delete-sdk-run.ps1' -or (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SourceSha256){Write-Output 'P6_UPLOAD_DELETE_SDK_STOP|SOURCE_PIN';exit 1}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p6-upload-delete-sdk-r02'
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
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-owned-delete.mjs') 6128 '842bed9f847030aba5c2b9044a4c73952f366ddf56818fd8ab6b8f57615ce18a'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-delete-contract.mjs') 5503 'f5152da4d2522f4f01b9c73d3c964653d1bedbc8b9a0f0cf8e7836f801eadb39'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-delete-sdk-qualifier.mjs') 7774 'c5f947bec09f5532c371c90ea08539a14766a6674cb31753767fb837c331d654'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-owned-readback.mjs') 7156 'ac42e150292fe84e7e6b1e382ce2ee1f03075564cbd3a4238661cddf1e6215fb'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-source-identity.mjs') 2813 'a56f4918f8f240f24415d38ebb47c22f8d0c96b27cf19933c719c7b65bd64109'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-creation-envelope.mjs') 8637 'edd02523b8daeb7be4b92bf82c7f6ea6597ec04c27ef275cfff03317d9f0c309'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-mutation-contract.mjs') 6460 'ae859a0a821492c7c20365c60d8caa0a17c64b0fb49cfffed77a8ac530532de9'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-mutation-witness.mjs') 4125 'e7a5ccac743415e420393d55e38476cae24856b603a4520449b5f6a4d928283c'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-owned-file-binding.mjs') 4896 '1a4c1832cb178b0d835a574e9c91e47658617e7dd8b775530f1d5cc7818a1ccc'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-owned-create-scope.mjs') 4987 '29aa0f6089fe2eeb25c507fd65cdcb6e7219c1acfb301a7f1afa3f8dded9bccf'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-owned-method-qualifier.mjs') 6579 '696de39c875082267953f0362001aa22f5f201e3a10ef31bba958fc2bf7e4467'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-methods-host-source.mjs') 5670 'f78737e97848f5a5fa287081584fec48dda7b9387ca41af40c67be7ea6846f8e'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-rewrite-closure-model.mjs') 5702 'b3d2635c259ec627f2650d3834aac423343498b4a20ff7aeec4bd7c6f37a94e9'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-storage-closure-qualifier.mjs') 5932 '04999cfab1a4aac8f73d3c35eb677f506efeb9b9d16f38daa98472bcbaf53754'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-rewrite-closure-candidate.mjs') 1491 'c7f11c3959de472023e11489ad9ae8263ded16cd5ccf83a9ea9c210b7f4ea5b7'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-storage-closure-host-source.mjs') 7213 '475574b3f488e2bec02365744d77ad3044f61ad76f663566e5b8b1e403bc0ed6'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-storage-method-qualifier.mjs') 5390 'c81f8711a31e364c1ca909c867f734985d1d2724ccab70cdd07147b8bf3c429c'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-plan.mjs') 11078 'b48254c894219a85b6b7d85fc5682240412eae796472319d0ff916bf6a48980e'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-rewrite-witness.mjs') 5677 '589d3c4c71ab76b13802bb20de8f8dc4df590faed97e0c0b680e4fb3327ffb10'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-copy-contract.mjs') 4915 '3a1b85189304d0e7afa774e3cd61205236d712f6434231bd0edb74b47ffb0a54'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-object-readback.mjs') 3942 'b70dd2671ba3dc24c06c3306f71e0da98d499c90ad494926bd2bd25fad3220e0'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-flow-runtime-storage-host-source.mjs') 5922 'eeca6e27dd60f679ea117a185afacd6f5c5542be4b7f0cd0195d642574782eb9'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\initial-scan-policy.js') 5076 'ac62e947b07cc79468a5465f94e2ac1a1000ad51ee170fcd9fa1caf6d5fd7acb'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\sensitive-vault-policy.js') 9084 '1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-delete-sdk-check.mjs') 18627 'bedd18169ded8a7aa1cb77177947dc076d7580d376255fda1f7a5d7c64f2bddc'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-scan-queue-source.mjs') 18237 '61fde333a4098b03a4e7f4bdde010afc4765ba694276d12242635c5ec97a99e9'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-receipt-candidate.mjs') 7161 'aec3e98bd09966367123c26ad16e2dbfef3aaebe36b5ee50c530335512e7e2e8'
    Require-OwnedFile (Join-Path $repo 'tools\package6-vault-auth-candidate.mjs') 3747 'cf71cc316f42b8c7a0f1b2cfbacad8483de9c36977444935f7af7c20486c9fcc'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-finalizer-runtime-source.mjs') 1658 '53172d92f5bce3abf93d0b7d206f63cde1d0374aad7257a892fa5133376910e6'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-finalizer-source.mjs') 5960 '2592661b2f3bee53f2bb81c7b9b81009a14b563e684049d0a30d3ca5329bbe21'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-provider-qualifier.mjs') 5363 '10b8cffbb6ef2039bc2cdae6e035fba15d7046a5b9e8c1454a94ebed54931265'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-recovery-closure.mjs') 7231 'e8012cb53005810491fb58b4092ded485be2b795fc081ac2e794f1500d36cb04'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retention-containment-candidate.mjs') 1966 'c50b46c7bde6a90106c18ff3e9726a814af2af56ea94781d7899658d4df22302'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-sdk-qualifier.mjs') 3266 '0fde429b561db8bddd899f3d583b486b3a7ef4859fbe7f84c6a7ca38ff2dbf3b'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-provider-host-source.mjs') 4801 '2e560cdcd406c82f2d3828bbbaf1501f6118e153f1975d96b5afbf8728c7cbe2'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-provider-check.mjs') 17319 '1e18f2882e3a2276bd882d7cb56e5c6a6554e9a5b02870bf711bbf5d028b6032'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-provider-qualifier.mjs') 4151 'be50d98a799b0b0a662b4f24b1441c39ee768e944cedf7e2cb4843e97e482424'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-runtime-qualification.mjs') 5994 'c7968e7deafed31d0514e25da5c994c3288c24758edbcf0089814030712fa720'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-runtime-source.mjs') 2429 '17290ef764a4908b0fc08c5c45629dc1a09564889d9c34b99fb0cca586cd8dd3'
    Require-OwnedFile (Join-Path $repo 'functions\sensitive-payroll-review-runtime-candidate.js') 2605 'b2d48a5ae568da28dc943fd93855b9c197d900b0dc4da05434eb80a20ffd2c46'
    Require-OwnedFile (Join-Path $repo 'tests\helpers\sensitive-payroll-review-fixture.mjs') 3173 '97618a4304d93b9aeb417572d0f461244e3bd4683401aa1a52206d74d039df48'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-provider-source.mjs') 5658 '44e1344bfc70fb663fa9b13038fec5981a3a8d237b0cee316fefcc1c6a3f6572'
    Require-OwnedFile (Join-Path $repo 'tools\package6-provider-source-trace.mjs') 2354 '28099406922972901a1ab59830c076ce62166330b112bd6cf0df930bdb3e257d'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-delete-sdk-proof.ps1') 7987 '2b6dfdc993fd99bd3e5241792a91668a2845dd1df68613fcd9fcd1e70ff8aa7d'
    Require-OwnedFile (Join-Path $repo 'tools\package6-provider-supervision-hooks.ps1') 2454 '16b391443eeef4f213a321d8968ef81e3c131f5253a9cb901b17525759ceee23'
    Require-OwnedFile (Join-Path $repo 'tools\package6-payroll-review-sdk-check.mjs') 5166 'dfa537eadda514732dd6a1f22c42340cdcc932b702f86617689e87ac4535ad71'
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
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package6-upload-delete-sdk-proof.ps1') 7987 '2b6dfdc993fd99bd3e5241792a91668a2845dd1df68613fcd9fcd1e70ff8aa7d' @('ConvertFrom-P6ProviderProcessReceipt','Confirm-P6ProviderProcessAbsent','Get-P6ProviderProofFailure','Get-P6ProviderObservedBudgetFailure','Invoke-P6ProviderProcessProof')
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package6-provider-supervision-hooks.ps1') 2454 '16b391443eeef4f213a321d8968ef81e3c131f5253a9cb901b17525759ceee23' @('Update-TrackedDescendants','Stop-ExactTree')
  Require-ExactWorkspaceAcl $retained;Require-Absent $root
  $stage='WORKSPACE';Initialize-SecureWorkspace $root
  $attempt=[IO.File]::Open((Join-Path $root 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $attempt.WriteByte(1);$attempt.Flush($true)
  foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home');
    'GCLOUD_PROJECT'='pal-safety-hub-staging';'GOOGLE_CLOUD_PROJECT'='pal-safety-hub-staging';'PAL_P6_PROVIDER_MODE'='NO_RPC';'METADATA_SERVER_DETECTION'='none';
    'FIREBASE_CONFIG'='{"projectId":"pal-safety-hub-staging"}';'NO_UPDATE_NOTIFIER'='1'}
  $entry=Join-Path $repo 'tools\package6-upload-delete-sdk-check.mjs'
  # Fresh proposed upload r01 source budget120s, SDK30s. Requires a NEW approval.
  # This source preparation authorizes neither invocation nor in-memory keygen.
  foreach($phase in @('SOURCE','SDK')){
    $stage=$phase
    $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
    $arguments=@($entry,$(if($phase -ceq 'SOURCE'){'--source-only'}else{'--approved-p6-upload-delete-sdk'}))
    $proof=Invoke-P6ProviderProcessProof -Node $node -Arguments $arguments -Root $root -Phase $phase -Nonce $nonce -Environment $environment
    if([Text.Encoding]::UTF8.GetByteCount(($proof|ConvertTo-Json -Depth 4)) -gt 8192){throw 'P6_PROVIDER_RECEIPT_CAP'}
    Write-Sdk14ProcessReceipt (Join-Path $root ($phase.ToLowerInvariant()+'.process.json')) $proof
    $failure=Get-P6ProviderProofFailure $proof
    if($null -ne $failure){throw $failure}
    $r=$proof.Result;$safe=Get-Sdk14ProcessResult $r
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'P6_PROVIDER_PHASE_FAILED'}
    if($phase -ceq 'SDK'){
      if([IO.File]::ReadAllText((Join-Path $root 'sdk.stdout')).Trim() -cnotmatch '\AP6_UPLOAD_DELETE_PASS\|DELETE_CASES_2\|DELETE_REPLIES_2\|METADATA_404_REPLIES_2\|NO_STORAGE_RPC\|APPS_0\|ABSENT_SUPPORTS_COLOR_([0-9]|1[0-6])\|ABSENT_GAX_METADATA_([0-9]|1[0-6])\z'){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}
      if(([int]$Matches[1]+[int]$Matches[2]) -gt 16){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}
    }
  }
  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P6_UPLOAD_DELETE_SDK_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P6_UPLOAD_DELETE_SDK_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_START_FAILED','STREAM_DRAIN_FAILED','P6_PROVIDER_PROCESS_FAILED','P6_PROVIDER_PHASE_FAILED','P6_PROVIDER_QUALIFICATION_FAILED','P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN','P6_PROVIDER_BUDGET_INVALID')){Write-Output ('P6_PROVIDER_FAILURE_REASON|'+$_.Exception.Message)}
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN')){$code=97;Write-Output 'P6_PROVIDER_SDK_SAFETY_UNCERTAIN'}
}finally{if($null -ne $attempt){$attempt.Dispose()}}
exit $code
