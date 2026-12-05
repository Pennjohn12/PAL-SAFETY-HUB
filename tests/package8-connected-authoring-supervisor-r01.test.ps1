# Source/AST and injected-value checks only. Never dot-source or invoke the runner.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $PSScriptRoot '../tools/package8-connected-authoring-r01-run.ps1'
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'RUNNER_SYNTAX'}
foreach($name in @('Get-P8RemainingBudget','Assert-P8ConnectedResult')){
  $nodes=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -CEQ $name)
  if($nodes.Count -ne 1){throw 'FUNCTION_EXTRACTION'}
  . ([scriptblock]::Create($nodes[0].Extent.Text))
}
function MustFail([scriptblock]$Action){$failed=$false;try{& $Action}catch{$failed=$true};if(-not $failed){throw 'EXPECTED_REJECTION'}}
if((Get-P8RemainingBudget 1000 190000 210000) -ne 190000 -or (Get-P8RemainingBudget 100000 190000 210000) -ne 110000 -or
 (Get-P8RemainingBudget 239000 5000) -ne 1000){throw 'BUDGET_ARITHMETIC'}
MustFail {Get-P8RemainingBudget 240000 5000};MustFail {Get-P8RemainingBudget -1 5000};MustFail {Get-P8RemainingBudget 0 1 240001}
'PASS budget uses one global deadline and remaining closure allocation'
$version='14ae16941a939fd8f0e1219e65f3d6416dafbd0ae23c4984d35319efdd184ac5'
$cases=@('new-create-ack-loss','fresh-own-recovery-and-view','locator-association-denials','wrong-actor-denial','expired-and-revoked-session-denials','disabled-activation-denial')
$paths=@(1..14|ForEach-Object{"owned/$_"});$hash='a'*64
$result=@{host=@{kind='CONNECTED_AUTHORING_R01';sourceVersion=$version;primary='passed';accepted=$true;closure=@{sdk='closed';app='closed';backend='closed';ok=$true};
 finalSnapshotRecords=14;deleteCalls=0;databasePersistence=$false;processShutdownProven=$false;elapsedMs=1000};
 matrix=@{sourceVersion=$version;records=14;cases=$cases;caseResults=@($cases|ForEach-Object{@{id=$_;passed=$true;denials=@()}});
 originalPreserved=$true;freshServiceRecovery=$true;realAuth=$false;realBrowser=$false;http=$false;cleanup=$false;databaseRulesCredit=$false;
 qualification='CONNECTED_AUTHORING_LOCAL_FIRESTORE_SYNTHETIC_AUTH_NOT_BROWSER_HTTP_RULES';counts=@{seedCreates=11;serviceCreates=3;callerOperations=12;transactions=11;transactionAttempts=11;
 lostAcknowledgements=1;scopeGuardDenials=3;collectionQueries=0;updates=0;deletes=0};ownedPaths=$paths;finalSnapshot=@{file='final-owned-records.json';bytes=2000;sha256=$hash;records=14}};
 snapshot=@{format='pal-p8-connected-authoring-final-owned-rows-v1';sourceVersion=$version;owner='revision-6a1438c90b2d48c5a21f7dc49386e0b1';records=@($paths|ForEach-Object{@{path=$_;data=@{synthetic=$true}}})}}
$result.matrix.caseResults[2].denials=@('SCOPE_GUARD_BEFORE_BACKEND','CURRENT_SERVICE_DENIAL','CURRENT_SERVICE_DENIAL','SCOPE_GUARD_BEFORE_BACKEND')|ForEach-Object{@{boundary=$_}}
$result.matrix.caseResults[3].denials=@(@{boundary='SCOPE_GUARD_BEFORE_BACKEND'})
$result.matrix.caseResults[4].denials=@(@{boundary='CURRENT_SERVICE_DENIAL'},@{boundary='CURRENT_SERVICE_DENIAL'})
$json=$result|ConvertTo-Json -Depth 30
$r=$json|ConvertFrom-Json -Depth 30
Assert-P8ConnectedResult $r.host $r.matrix $r.snapshot $paths $hash 2000 60000
'PASS exact new host/matrix/snapshot evidence is bound without relying on old stdout marker'
foreach($mutate in @(
 {param($r)$r.host.closure.sdk='failed'}, {param($r)$r.host.primary='failed'}, {param($r)$r.host.elapsedMs=60000},
 {param($r)$r.matrix.counts.collectionQueries=1}, {param($r)$r.matrix.counts.serviceCreates=4},
 {param($r)$r.matrix.caseResults[3].denials[0].boundary='CURRENT_SERVICE_DENIAL'},
 {param($r)$r.matrix.caseResults[0].passed='true'}, {param($r)$r.matrix.databaseRulesCredit=$true},
 {param($r)$r.snapshot.records[0].path='outside/record'}, {param($r)$r.matrix.finalSnapshot.sha256='b'*64}
)){$r=$json|ConvertFrom-Json -Depth 30;& $mutate $r;MustFail {Assert-P8ConnectedResult $r.host $r.matrix $r.snapshot $paths $hash 2000 60000}}
'PASS failed closure, excess operations, inflated denial credit and substituted snapshot cannot pass'
$source=[IO.File]::ReadAllText($path)
foreach($needle in @('GO $PlanSha256 $hostBudget','PAL_APPROVED_P8_CONNECTED_AUTHORING','HOST_NODE,FIRESTORE_JAVA','SCOPE_GUARD_BEFORE_BACKEND',
 'SUPERVISOR_METADATA_CAP','16777216','forcedStop=$forcedStop','primaryOutcome=$primaryOutcome','closureOutcome=$closureOutcome')){
 if(-not $source.Contains($needle)){throw ('MISSING_CONTROL '+$needle)}
}
if($source.Contains('current-recovery-r02') -or $source.Contains('$plan.fixture.records -ne 28') -or $source.Contains('[IO.File]::AppendAllText(')){throw 'STALE_RUNNER_CONTRACT'}
'PASS new source contract retains isolation and bounded evidence with no old-attempt reuse'
$definition=[regex]::Match($source,"(?s)Add-Type -TypeDefinition @'\r?\n(?<code>.*?)\r?\n'@")
if(-not $definition.Success){throw 'MANAGED_SOURCE_EXTRACTION'}
# Compile declarations only. Never call kernel/path metadata methods. The two
# writer calls below exceed their cap before any filesystem IO can occur.
Add-Type -TypeDefinition $definition.Groups['code'].Value
[P8ConnectedEvidence]::MetadataBytes=524288
MustFail {[P8ConnectedEvidence]::WriteNew('NO_FILE_MAY_BE_CREATED','x',$false)}
[P8ConnectedEvidence]::MetadataBytes=520192
MustFail {[P8ConnectedEvidence]::AppendAllText('NO_FILE_MAY_BE_CREATED','x')}
'PASS managed metadata cap code compiles and rejects excess before filesystem IO'
'5 distinct source/injected supervisor checks; no runtime/process/listener/SDK execution'
