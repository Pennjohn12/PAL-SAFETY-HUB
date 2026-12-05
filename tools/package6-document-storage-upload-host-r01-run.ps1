# ONE-RUN TOOL CANDIDATE: existing November6 cache-only trust evidence reused.
# Explicit new invocation/tool approval required; no global runtime adoption.
# SOURCE-ONLY document adaptation of reviewed r04 supervisor SHA ce87bee9c7d86fad619f9b2915126a6b75a2f05012107f6781cc0ee1a41eb65c.
# PREPARED ONLY. Requires NEW explicit approval for one native Upload constructor
# with injected memory-only auth/response, no keys or credentials, fresh Upload-only
# r01 root and 120s/30s budgets with bounded probes. Not an HTTP or journey test.
param([switch]$ApprovedP6DocumentStorageUploadHostCheck,[switch]$ApprovedP6PowerShellCandidate,[string]$Executor='',[string]$SourceSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedP6DocumentStorageUploadHostCheck -or -not $ApprovedP6PowerShellCandidate -or $Executor -cne 'CONTROL_ROOM' -or $SourceSha256 -cnotmatch '\A[a-f0-9]{64}\z'){Write-Output 'P6_DOCUMENT_STORAGE_UPLOAD_HOST_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1}
if($PSCommandPath -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB\tools\package6-document-storage-upload-host-r01-run.ps1' -or (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SourceSha256){Write-Output 'P6_DOCUMENT_STORAGE_UPLOAD_HOST_STOP|SOURCE_PIN';exit 1}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p6-document-storage-upload-host-r01'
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
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-storage-upload-loader-source.mjs') 17969 '09e8727cf854e4857d6e060a1425e88465ab76aca2e7d7e95831f12c7b69027b'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-storage-upload-host-source.mjs') 10073 '96f2ce746cd05e41761ed62011dd8db84f4866f51cb72f4e161bfc1b39a48de5'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-storage-upload-qualification-source.mjs') 9219 'd0652cd854b3872d78d6b48388e6844f74d094ba498a3a11d3ecbe40e7d8c935'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-put-observer-source.mjs') 18697 '7e37bdf0c00d2241dd1e4f4fc5ef665c2fc32014d9ae06de7b7a749e57ed5c68'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-upload-writer-start-source.mjs') 7317 '2ab079e29582ae77783015d1f722382aca9d5e7b177807c74172ec0e45bd666f'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-upload-reader-containment-source.mjs') 8453 '6cf819cbfb67bda6d3a69e300ef3446be4cce22dfe87155271aa1c5d4f5e18d1'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-upload-upstream-wait-source.mjs') 5972 'ff83ae6a6eeb4e8d01290315263d2a89aef6ef1cc7dc1cc0b5ec27ffea907576'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-put-contract.mjs') 9642 '0929319955330657268d7ec6ef9c49d7d9547d1e9e5b18c981fe9321ffb011d4'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-session-contract.mjs') 9614 'a5cb355475e194ba2f07b3f76692e3a79440b24cefbf6a1abe2a0d5b9a575d02'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-object-plan.mjs') 4547 '6a650868b09e561341db93e53521489c168869ada69a167f7d6389b7ea5083ed'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-journal.mjs') 13334 '414f211e54080a550c6896fa30a069c9340d4ca69fab9bcc46010ff52dbc1f1e'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-plan.mjs') 4004 'a91350da9fa6591e48b603ccaf9b80dda1779c2423b9aa914d8adb56f52285f8'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-storage-upload-host-source.mjs') 8846 '5a686811815301207f2d0db5219f6943c2f84b55669841b5d97faf62b1424fd4'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-firestore-loader-source.mjs') 17112 '6904902c357d23a65cda33939f22e9173b862d6c30875eac8087ff54e38bd82a'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-firestore-host-source.mjs') 16135 '680533508b7d6e8005830c5510e9b240691e88e1aa218fd0060e694f2bfd6331'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-firestore-entry-source.mjs') 7622 'be915fc6a0eb9c9c2f9c6f33584a348636ab41366726e32ea934eca2b430b245'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-firestore-factory-source.mjs') 18975 '39c550b85a9d293e58af58534f4dc69ced28118950c41285422693a3223a7e85'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-transaction-hook-source.mjs') 19565 '7cc278ea9a0034926be7499b42b4eff687299ef3e57f66b33611ac0c927f3057'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-add-hook-source.mjs') 10852 '64cd1106b6b7d49de2c2028f14da5294fc75aa29d7de4eff264c034d3f3a2ceb'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-update-hook-source.mjs') 7581 '54dbf4bb688bb578413e065f34eae124263ed462f3f61deee9ce6d627cd37fbb'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-flow-runtime-firestore-qualification-source.mjs') 13612 '427d0ff9a4e40feee08db30e0eb7940217a612bf740ef17e798116742d048ea7'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-provider-r04-source.mjs') 3986 'e5cd6d4f27671bbcd08c6f5354b37329db82ec69fab4fce0d060ba38ab6a116d'
    Require-OwnedFile (Join-Path $repo 'tools\package6-upload-initiation-source.mjs') 7909 '506b9574721ccee3e8936dea98fe63fd986f78ddf6aaed407cfa8782bf4af916'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-initiation-source.mjs') 3907 '0feef41b3211f2da729d5f191657c71c203afe83e43264b0d63bb87719f0a1a6'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-initiation-provider-qualifier.mjs') 6362 '2a0fbe8c0f89d1af78ca4facdbc35598369a52c85fb8db2e50177837b6ce8ba2'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-provider-r03-source.mjs') 4448 '21355a87745ed37bc0c346d3642e66d155e4f62f6bf1be96c96e25a61c996967'
    Require-OwnedFile (Join-Path $repo 'tools\package6-retained-source-identity.mjs') 2813 'a56f4918f8f240f24415d38ebb47c22f8d0c96b27cf19933c719c7b65bd64109'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-provider-r02-source.mjs') 5179 'ba4df2bd8219e0ba06dd9e9662a4c40a770d8be3927dc6b3a3df5bd291d13418'
    Require-OwnedFile (Join-Path $repo 'functions-employee-link\activation-mode.js') 271 '156b286eeefea0545a256f9c791359313e7b71c7a696419f80f61ea31bc20702'
    Require-OwnedFile (Join-Path $repo 'functions-employee-link\callable-error.js') 701 '53c212f40e2e7137f0d0fe14b6d7bf86a9b58e3f7000a7b3b4c1cddde199d2aa'
    Require-OwnedFile (Join-Path $repo 'functions-employee-link\privileged-auth-policy.js') 9185 '6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\document-journey-host-candidate.js') 7105 'ef0f371d39b43aa04b5741cd32e439685b3b949909a68782a008c1210043075b'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\initial-scan-http-runtime-candidate.js') 4225 '6ba77750228278550026f1ead896831c89b044138f7a337f18a09db3fd448ba1'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\initial-scan-policy.js') 5076 'ac62e947b07cc79468a5465f94e2ac1a1000ad51ee170fcd9fa1caf6d5fd7acb'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\initial-scan-private-http-candidate.js') 1942 '9ebe7af0e12d5022673a493d5fe127ce4aa888c442ad2f5d3b48081f5ede44d3'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\initial-scan-server-candidate.js') 2176 '81fc020975bb3887aa2d53db69fa62f142076adbf48a9e1655fb591b7eda7e17'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\public-upload-finalizer-runtime-candidate.js') 2922 'd99a78fed8b2ab55c219dd80f4f8163d1a0c8f264ccfa45a1aabbed5c6d4c3e4'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\public-upload-receipt-candidate.js') 3815 '43cdde1dea79eb085be37795d63b83bc4cc18f894629e73b30fe254a6af04f80'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\scanner-certificate-https-candidate.js') 3504 '887b739fb39aa80c29b6e25397b5c19ece4ef5f5cdb1925eadcd370ea3df3a5c'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\scanner-oidc-provider-candidate.js') 3515 '3a61de6553ae4b17602d39bef13360d09d74f7634a609a2bc554d1aa138ba72d'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\scanner-oidc-request-verifier-candidate.js') 4319 '83a40c07a1cb0b2c8feb6f5ab0ee51219b31dfdc90764e0b179f9903a70af55a'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\sensitive-vault-actor-candidate.js') 1862 '09fcb7e68960e897842831f15b30cc2c4a70f571775d8db8789a385bd603fbe2'
    Require-OwnedFile (Join-Path $repo 'functions-public-intake\sensitive-vault-policy.js') 9084 '1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6'
    Require-OwnedFile (Join-Path $repo 'functions\employee-link-policy.js') 18191 '13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f'
    Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-access.js') 17240 '1da4205f0941b41582d55ccefb1677a45f8b58cab1bde87ecce07e5feb34f3a6'
    Require-OwnedFile (Join-Path $repo 'functions\incident-reviewer-production-binding.js') 1720 '3de550530d8b83b36267805c77182351139639c8c5b9d2af5a9ace878da7ad98'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-authorization.js') 2297 '1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-completion-policy.js') 2417 '59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-facts-reader.js') 7168 '0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-firestore-authorization.js') 2985 '0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-catalog.json') 34399 '2519926321780e1b35a9d491968a929195ac0ca847c740208fb9a40294f48b3a'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-form-payload.js') 4154 '66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-policy.js') 7583 '871360ddd27d72f4891685e326a2aa2e976dc8756b0cfc5397807ccddf65a3ae'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-history-transaction.js') 5675 '05f074b228bf90d4f49dbeb1f36ed297548823163812c00ad84829acec1913db'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-production-read-binding.js') 1743 'b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-project-normalizer.js') 2213 'b0daa55e5a6b6500738f4a7aaf05262683a80ea521e41f0076cb6226b2b03b3e'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-record-receipts.js') 4540 '8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-request-contract.js') 5159 '1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-session-service.js') 6079 '65765eb6e4d34596e629e2c8c6eaac05cebaa09a150c85a61d5cd4cfb6e628bc'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-snapshot-providers.js') 2142 'c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-binding.js') 1826 'a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-production-binding.js') 3309 '1cf5554e1acd6d930651c40fc20a3dee8745a40d30d66cbfe373e3834c2b5148'
    Require-OwnedFile (Join-Path $repo 'functions\linked-field-submission-transaction.js') 9405 'ab415c1c7690368019b1d49eb5e717a26833d3d2fd41b576984a4684fb843b08'
    Require-OwnedFile (Join-Path $repo 'functions\linked-identity-pair-projection.js') 3511 '227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e'
    Require-OwnedFile (Join-Path $repo 'functions\linked-project-policy.js') 2804 'b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd'
    Require-OwnedFile (Join-Path $repo 'functions\two-person-approval-policy.js') 1737 '6334fda3553fab1c02614110a93361d1152cc81c5301d0cbc9a020c9b7ffec4e'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-provider-host-source.mjs') 8200 '00f2589de9811ab074ef8553654f0f4924788c4096e57efe78d716636a8908a9'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-provider-qualifier.mjs') 6118 '555cd0e3a4abebdcc1363925a94de6dcba9cf6c0e8ee39058df9710f54bba78b'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-server-source.mjs') 4530 '0ee6f1e3e949967e1050a0b3e01ad0856ed9e1ee512ac9b752ed8029c7325229'
    Require-OwnedFile (Join-Path $repo 'tools\package6-public-intake-update-source.mjs') 4654 '3dadfc2e6fc68e5554019f269cbb79fd7ec550cf69a3b6d20d30e0a1c8843f8d'
    Require-OwnedFile (Join-Path $repo 'tools\package6-public-intake-view-source.mjs') 3931 '501b931b4cd693fa22aed7c4ca14583669e97d1012e4756ae57ab156d59dd13a'
    Require-OwnedFile (Join-Path $repo 'tools\package6-vault-routes-source.mjs') 6402 'd770ac696839dc51f592f655418f084ec3fb1e72aca04bcd8c39a39a7f1fb59c'
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-storage-upload-host-r01-check.mjs') 17829 'aa3593c546ba60cb94ead57274a7f6e57442efbb4b42bf48568e198fbca1761b'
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
    Require-OwnedFile (Join-Path $repo 'tools\package6-document-storage-upload-host-r01-proof.ps1') 8006 '5adf5650776972abdea3b5d64085f0521bd30b4bfcbeafabd0c2eb446225bcba'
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
  Import-ReviewedDefinitions (Join-Path $repo 'tools\package6-document-storage-upload-host-r01-proof.ps1') 8006 '5adf5650776972abdea3b5d64085f0521bd30b4bfcbeafabd0c2eb446225bcba' @('ConvertFrom-P6ProviderProcessReceipt','Confirm-P6ProviderProcessAbsent','Get-P6ProviderProofFailure','Get-P6ProviderObservedBudgetFailure','Invoke-P6ProviderProcessProof')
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
  $entry=Join-Path $repo 'tools\package6-document-storage-upload-host-r01-check.mjs'
  # Fresh proposed Storage Upload-only r01 source budget120s, SDK30s. Requires a NEW approval.
  # This source preparation authorizes neither invocation nor in-memory keygen.
  foreach($phase in @('SOURCE','SDK')){
    $stage=$phase
    $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
    $arguments=@($entry,$(if($phase -ceq 'SOURCE'){'--source-only'}else{'--approved-p6-document-storage-upload-host'}))
    $proof=Invoke-P6ProviderProcessProof -Node $node -Arguments $arguments -Root $root -Phase $phase -Nonce $nonce -Environment $environment
    if([Text.Encoding]::UTF8.GetByteCount(($proof|ConvertTo-Json -Depth 4)) -gt 8192){throw 'P6_PROVIDER_RECEIPT_CAP'}
    Write-Sdk14ProcessReceipt (Join-Path $root ($phase.ToLowerInvariant()+'.process.json')) $proof
    $failure=Get-P6ProviderProofFailure $proof
    if($null -ne $failure){throw $failure}
    $r=$proof.Result;$safe=Get-Sdk14ProcessResult $r
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0){throw 'P6_PROVIDER_PHASE_FAILED'}
    if($phase -ceq 'SDK'){
      if([IO.File]::ReadAllText((Join-Path $root 'sdk.stdout')).Trim() -cnotmatch '\AP6_DOCUMENT_STORAGE_UPLOAD_HOST_PASS\|EXPORTS_1\|UPLOAD_1\|INJECTED_AUTH_1\|INJECTED_RESPONSE_1\|MEMORY_BYTES_9\|HOOKS_RESTORED_4\|NO_HTTP\|JOURNEY_UNQUALIFIED\|ABSENT_SUPPORTS_COLOR_([0-9]|1[0-6])\|ABSENT_GAX_METADATA_([0-9]|1[0-6])\z'){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}
      if(([int]$Matches[1]+[int]$Matches[2]) -gt 16){throw 'P6_PROVIDER_QUALIFICATION_FAILED'}
    }
  }
  Require-OwnedFile $hostFile 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  Require-ReviewSources;Require-ExactWorkspaceAcl $retained;Require-ExactWorkspaceAcl $root
  $code=0;Write-Output 'P6_DOCUMENT_STORAGE_UPLOAD_HOST_CHECK_PASS|EVIDENCE_PRESERVED'
}catch{
  Write-Output ('P6_DOCUMENT_STORAGE_UPLOAD_HOST_CHECK_FAIL|'+$stage+'|EVIDENCE_PRESERVED')
  if($_.Exception.Message -cin @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_START_FAILED','STREAM_DRAIN_FAILED','P6_PROVIDER_PROCESS_FAILED','P6_PROVIDER_PHASE_FAILED','P6_PROVIDER_QUALIFICATION_FAILED','P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN','P6_PROVIDER_BUDGET_INVALID')){Write-Output ('P6_PROVIDER_FAILURE_REASON|'+$_.Exception.Message)}
  if($_.Exception.Message -cin @('PROCESS_UNCLASSIFIED','PROCESS_TREE_TERMINATION_FAILED','PROCESS_DESCENDANT_REMAINS','STREAM_DRAIN_FAILED','PROCESS_RESULT_INVALID','P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN')){$code=97;Write-Output 'P6_PROVIDER_SDK_SAFETY_UNCERTAIN'}
}finally{if($null -ne $attempt){$attempt.Dispose()}}
exit $code
