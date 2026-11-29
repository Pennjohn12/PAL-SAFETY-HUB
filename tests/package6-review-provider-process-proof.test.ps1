$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $PSScriptRoot '..\tools\package6-review-provider-process-proof.ps1'
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if($errors.Count -ne 0){throw 'PROOF_TEST_PARSE'}
# Export definitions only; do not invoke the wrapper, SDK, real probe, process
# helper, file receipt reader or ACL/evidence-root operations.
$definitions=@($ast.EndBlock.Statements)
if($definitions.Count -ne 5 -or @($definitions|Where-Object{$_ -isnot [Management.Automation.Language.FunctionDefinitionAst]}).Count){throw 'PROOF_TEST_TOP_LEVEL'}
foreach($definition in $definitions){. ([scriptblock]::Create($definition.Extent.Text))}
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe';$nonce='a'*64
function Assert-True([bool]$value){if(-not $value){throw 'PROOF_TEST_ASSERT'}}
function Assert-Denied([scriptblock]$action,[string]$expected){$denied=$false;try{& $action|Out-Null}catch{if($_.Exception.Message -cne $expected){throw};$denied=$true};Assert-True $denied}
function Receipt { @{version=1;pid=12345;parentPid=23456;nonce=$nonce;phase='SDK';executable=$node} }
$cases=0
$json=Receipt|ConvertTo-Json -Compress
Assert-True ((ConvertFrom-P6ProviderProcessReceipt $json $nonce SDK $node 23456) -eq 12345);$cases++
foreach($mutation in @({param($r)$r.parentPid=22222},{param($r)$r.pid=23456},{param($r)$r.pid=0},{param($r)$r.pid=1.5},{param($r)$r.nonce='b'*64},{param($r)$r.phase='SOURCE'},{param($r)$r.executable='different.exe'},{param($r)$r.version=2},{param($r)$r.extra='unexpected'})){
  $r=Receipt;& $mutation $r;Assert-Denied {ConvertFrom-P6ProviderProcessReceipt ($r|ConvertTo-Json -Compress) $nonce SDK $node 23456} P6_PROVIDER_PROOF_INVALID
};$cases++
foreach($bad in @('null','[]','{','{"version":1,"version":1}',($json -replace '"pid":12345','"pid":"12345"'),($json+' '*513))){Assert-Denied {ConvertFrom-P6ProviderProcessReceipt $bad $nonce SDK $node 23456} P6_PROVIDER_PROOF_INVALID};$cases++
Assert-Denied {ConvertFrom-P6ProviderProcessReceipt $json ('x'*64) SDK $node 23456} P6_PROVIDER_PROOF_INVALID
Assert-Denied {ConvertFrom-P6ProviderProcessReceipt $json $nonce SDK 'different' 23456} P6_PROVIDER_PROOF_INVALID
Assert-Denied {ConvertFrom-P6ProviderProcessReceipt $json $nonce OTHER $node 23456} P6_PROVIDER_PROOF_INVALID;$cases++
$script:probed=@();Assert-True (Confirm-P6ProviderProcessAbsent 12345 {param($id)$script:probed+= $id});Assert-True ($script:probed.Count -eq 1 -and $script:probed[0] -eq 12345);$cases++
Assert-Denied {Confirm-P6ProviderProcessAbsent 12345 {param($id)[pscustomobject]@{ProcessId=$id}}} P6_PROVIDER_SHUTDOWN_UNVERIFIED
Assert-Denied {Confirm-P6ProviderProcessAbsent 12345 {param($id)throw 'synthetic denied probe'}} P6_PROVIDER_SHUTDOWN_UNVERIFIED
Assert-Denied {Confirm-P6ProviderProcessAbsent 0 {throw 'must not probe'}} P6_PROVIDER_SHUTDOWN_UNVERIFIED;$cases++
$commands=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
Assert-True ('Invoke-BoundedCapped' -cin $commands);Assert-True ('Get-CimInstance' -cin $commands)
foreach($forbidden in @('Start-Process','Stop-Process','Remove-Item','Set-Acl','New-Item','Invoke-WebRequest')){Assert-True ($forbidden -cnotin $commands)}
$source=$ast.Extent.Text
Assert-True ($source.Contains('Require-Absent $proof'));Assert-True ($source.Contains('[IO.FileShare]::None'));Assert-True ($source.Contains('PrimaryFailure=$primary;ProofFailure=$proofFailure'))
Assert-True ($source.Contains("{120000}else{30000}"));Assert-True (-not $source.Contains("{10000}else{30000}"));Assert-True ($source.Contains("{1048576}else{65536}"));$cases++
Assert-True ($source.Contains('Get-CimInstance -ClassName Win32_Process'));Assert-True ($source.Contains('-OperationTimeoutSec 5'))
$proof=@{Result=$null;PrimaryFailure='PROCESS_TIMEOUT';ProofFailure=$null;ShutdownVerified=$true}
Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'PROCESS_TIMEOUT')
foreach($primary in @('PROCESS_OUTPUT_CAP','PROCESS_START_FAILED','STREAM_DRAIN_FAILED')){$proof.PrimaryFailure=$primary;Assert-True ((Get-P6ProviderProofFailure $proof) -ceq $primary)}
$proof.PrimaryFailure='PRIVATE UNKNOWN DETAIL';Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_PROCESS_FAILED');$cases++
$proof.PrimaryFailure='PROCESS_TIMEOUT';$proof.ShutdownVerified=$false
Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN')
$proof.ShutdownVerified=$true;$proof.ProofFailure='P6_PROVIDER_PROOF_INVALID'
Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN');$cases++
$proof.ProofFailure=$null;$proof.PrimaryFailure='P6_PROVIDER_TREE_PROBE_FAILED'
Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN');$cases++
$proof.PrimaryFailure=$null;$proof.ProofFailure=$null
Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_PROCESS_FAILED')
$proof.Result=@{ExitCode=0};Assert-True ($null -eq (Get-P6ProviderProofFailure $proof));$cases++
foreach($budget in @(120000,30000)){
  Assert-True ($null -eq (Get-P6ProviderObservedBudgetFailure ($budget-1) $budget))
  Assert-True ((Get-P6ProviderObservedBudgetFailure $budget $budget) -ceq 'P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN')
  Assert-True ((Get-P6ProviderObservedBudgetFailure ($budget+1) $budget) -ceq 'P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN')
}
Assert-True ((Get-P6ProviderObservedBudgetFailure -1 120000) -ceq 'P6_PROVIDER_BUDGET_INVALID')
Assert-True ((Get-P6ProviderObservedBudgetFailure 0 90000) -ceq 'P6_PROVIDER_BUDGET_INVALID')
$proof.PrimaryFailure='P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN';Assert-True ((Get-P6ProviderProofFailure $proof) -ceq 'P6_PROVIDER_EXIT_DEADLINE_UNCERTAIN');$cases++
Write-Output ('P6_PROVIDER_PROCESS_PROOF_OFFLINE_PASS|CASES='+$cases+'|PURE_PARSE_MOCK_ONLY|NO_CHILD_ROOT_OS_PROBE')
