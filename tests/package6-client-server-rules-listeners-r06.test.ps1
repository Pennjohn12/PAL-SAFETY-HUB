# Model/source-only listener checks. Does not invoke OS listener APIs or engines.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path $PSScriptRoot -Parent;$file=Join-Path $repo 'tools/package6-client-server-rules-local-run-r06.ps1'
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SOURCE_PARSE'}
foreach($name in @('Assert-P6OwnedListenerSet','Assert-P6StoppedListenerSet')){
  $defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
  if($defs.Count -ne 1){throw 'FUNCTION_SOURCE'};. ([scriptblock]::Create($defs[0].Extent.Text))
}
$script:checks=0;$java='C:\exact\java.exe';$owned=@(10,20,30,40)
$identity=@{Role='FIRESTORE_JAVA';LiveKernelBinding=$true;Observation=@{ProcessId=20;InExactJob=$true;KernelError=$null;CreationFileTimeUtc=1234;KernelImage=$java}}
function Row([int]$Port,[int]$Owner=20,[string]$Address='127.0.0.1'){return [pscustomobject]@{LocalPort=$Port;OwningProcess=$Owner;LocalAddress=$Address}}
function GoodRows(){return @((Row 8097),(Row 8098),(Row 9151),(Row 9201 10),(Row 55001))}
function Check($Rows,[int]$Latched=0){return Assert-P6OwnedListenerSet $Rows $owned 10 $identity $java $Latched}
function Denied([scriptblock]$Work,[string]$Reason){$denied=$false;try{& $Work|Out-Null}catch{if($_.Exception.Message -notlike "*$Reason*"){throw};$denied=$true};if(-not $denied){throw "EXPECTED_$Reason"};$script:checks++}
$initial=Check (GoodRows);if($initial.port -ne 55001 -or $initial.ownerProcessId -ne 20 -or $initial.ownerCreationFileTimeUtc -ne 1234){throw 'LATCH_RECEIPT'};$script:checks++
$again=Check (GoodRows) 55001;if($again.port -ne 55001){throw 'STABLE_PORT'};$script:checks++
$null=Check (@(GoodRows)+(Row 60000 999));$script:checks++
Denied {Check (@(GoodRows)+(Row 55002))} 'INTERNAL_LISTENER_COUNT'
Denied {Check (@(GoodRows|Where-Object LocalPort -ne 55001))} 'INTERNAL_LISTENER_COUNT'
Denied {Check (@(GoodRows|Where-Object LocalPort -ne 8098))} 'FIXED_LISTENER_OWNERSHIP'
Denied {Check (@(GoodRows)+(Row 8097))} 'FIXED_LISTENER_OWNERSHIP'
Denied {Check (@(GoodRows)+(Row 8097 999))} 'FIXED_LISTENER_OWNERSHIP'
Denied {Check (@(GoodRows)+(Row 55001 999 '192.0.2.1'))} 'INTERNAL_LISTENER_OWNER_CONFLICT'
foreach($address in @('0.0.0.0','::','::1','localhost','192.0.2.1')){
  Denied {Check (@(GoodRows|Where-Object LocalPort -ne 55001)+(Row 55001 20 $address))} 'UNAPPROVED_LISTENER_ADDRESS'
}
foreach($owner in @(10,30,40)){
  Denied {Check (@(GoodRows|Where-Object LocalPort -ne 55001)+(Row 55001 $owner))} 'UNAPPROVED_LISTENER_OWNER'
}
Denied {Check (@(GoodRows|Where-Object LocalPort -ne 55001)+(Row 4417))} 'UNAPPROVED_LISTENER_ADDRESS'
Denied {Check (GoodRows) 55002} 'INTERNAL_LISTENER_CHANGED'
Denied {Check @($null)} 'LISTENER_MODEL'
Denied {Check (@(GoodRows)+[pscustomobject]@{LocalPort='55002';OwningProcess=20;LocalAddress='127.0.0.1'})} 'LISTENER_MODEL'
$identity.LiveKernelBinding=$false;Denied {Check (GoodRows)} 'FIRESTORE_LISTENER_KERNEL_IDENTITY';$identity.LiveKernelBinding=$true
Assert-P6StoppedListenerSet @() $owned 55001;$script:checks++
Assert-P6StoppedListenerSet @((Row 60000 999)) $owned 55001;$script:checks++
Denied {Assert-P6StoppedListenerSet @((Row 60000 20)) $owned 55001} 'STOPPED_LISTENER_REMAINS'
Denied {Assert-P6StoppedListenerSet @((Row 55001 999)) $owned 55001} 'STOPPED_LISTENER_REMAINS'
Denied {Assert-P6StoppedListenerSet @((Row 8097 999)) $owned 55001} 'STOPPED_LISTENER_REMAINS'
$source=[IO.File]::ReadAllText($file)
if($source.IndexOf("stage='ENGINES_READY_BEFORE_CLASSIFICATION'") -ge $source.IndexOf('$internalListener=Assert-P6OwnedListenerSet')){throw 'RAW_READY_LOG_ORDER'};$script:checks++
if($source.IndexOf("stage='MATRIX_COMPLETE_BEFORE_CLASSIFICATION'") -ge $source.IndexOf('$rechecked=Assert-P6OwnedListenerSet')){throw 'RAW_RECHECK_LOG_ORDER'};$script:checks++
if(-not $source.Contains('$latchedInternalPort=$internalListener.port') -or -not $source.Contains('$java $latchedInternalPort') -or -not $source.Contains('MISSING_LISTENER_RECHECK')){throw 'LATCH_RECHECK_REQUIRED'};$script:checks++
# Reuse the existing same-JAR/class evidence and historical bounded-contract pass.
$evidencePaths=@('PAL_CONTROL/PACKAGE_8_10_DIRECT_JAVA_INTERNAL_PORT_LOCAL_2026_10_24.json','PAL_CONTROL/PACKAGE_8_10_CANONICAL_FIELD_READ_DIRECT_PASS_2026_10_24.json')
$hashes=@('9e4f30cda21737609a7c60cb54eb3bfa87022d3c6d776c1762eefe384bfec8d4','ed319cf530ac2754baf3f4ee34d51dff0c2b83a6daecfad314d5117b892b9529')
for($i=0;$i -lt 2;$i++){if((Get-FileHash -LiteralPath (Join-Path $repo $evidencePaths[$i])).Hash.ToLowerInvariant() -cne $hashes[$i]){throw 'EVIDENCE_PIN'};$script:checks++}
$evidence=[IO.File]::ReadAllText((Join-Path $repo $evidencePaths[0]))|ConvertFrom-Json
$jarPath='C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar'
if((Get-FileHash -LiteralPath $jarPath).Hash.ToLowerInvariant() -cne $evidence.sourceEvidence.jar.sha256){throw 'JAR_PIN'};$script:checks++
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipFile]::OpenRead($jarPath)
try{$entry=$zip.GetEntry($evidence.sourceEvidence.grpcClass.entry);$input=$entry.Open();$memory=[IO.MemoryStream]::new();try{$input.CopyTo($memory);$bytes=$memory.ToArray()}finally{$input.Dispose();$memory.Dispose()}}finally{$zip.Dispose()}
if($bytes.Length -ne $evidence.sourceEvidence.grpcClass.bytes -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $evidence.sourceEvidence.grpcClass.sha256){throw 'CLASS_PIN'};$script:checks++
Write-Output "P6_R06_LISTENER_SOURCE_MODEL_PASS|$script:checks|NO_OS_LISTENER_QUERY_NO_ENGINES"
