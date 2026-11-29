param([switch]$CheckActualMetadata)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'tools/package6-client-server-rules-paths.ps1')
$script:checks=0
function Expect-P6PathFailure([scriptblock]$Work,[string]$Reason){
  $failed=$false
  try{& $Work|Out-Null}catch{if($_.Exception.Message -notlike "*$Reason*"){throw};$failed=$true}
  if(-not $failed){throw "Expected $Reason"};$script:checks++
}
$file=Join-Path $repo 'tools/package6-client-server-rules-paths.ps1'
foreach($variant in 0..15){
  Assert-P6PathComponent $file @{Canonical='\\?\'+$file;Attributes=0x420;Tag=([uint32]2415919130 -bor ($variant -shl 12))} $true
  $script:checks++
}
Assert-P6PathComponent $file @{Canonical=$file;Attributes=0x20;Tag=0} $false;$script:checks++
foreach($attrs in @(0x1420,0x40420,0x400420)){
  Expect-P6PathFailure {Assert-P6PathComponent $file @{Canonical=$file;Attributes=$attrs;Tag=[uint32]2415919130} $true} 'NOT_HYDRATED'
}
foreach($tag in @([uint32]2684354572,[uint32]2684354563,[uint32]2147483671,[uint32]2415919131)){
  Expect-P6PathFailure {Assert-P6PathComponent $file @{Canonical=$file;Attributes=0x420;Tag=$tag} $true} 'REPARSE_DENIED'
}
Expect-P6PathFailure {Assert-P6PathComponent $file @{Canonical=$file;Attributes=0x420;Tag=[uint32]2415919130} $false} 'REPARSE_DENIED'
Expect-P6PathFailure {Assert-P6PathComponent $file @{Canonical='C:\different\file';Attributes=0x20;Tag=0} $true} 'CANONICAL_MISMATCH'
Expect-P6PathFailure {Assert-P6PathComponent $file @{Canonical=$file;Attributes=0x20;Tag=1} $true} 'TAG_WITHOUT_REPARSE'
$script:visited=[Collections.Generic.List[string]]::new()
$reader={param($p)
  $script:visited.Add($p);$cloud=$p.StartsWith('C:\Users\JVPAN\OneDrive',[StringComparison]::OrdinalIgnoreCase)
  return @{Canonical=$p;Attributes=$(if($cloud){0x420}else{0x20});Tag=$(if($cloud){[uint32]2415943706}else{0})}
}
$result=Assert-P6LocalHydratedPath $file $reader
if($result -cne $file -or $script:visited[0] -cne 'C:\' -or $script:visited[-1] -cne $file){throw 'TOP_DOWN_ORDER'};$script:checks++
foreach($target in @('C:\Users\JVPAN\AppData\Local\Temp\file','C:\Users\JVPAN\.cache\file','C:\Users\JVPAN\OneDriveOther\file')){
  Expect-P6PathFailure {Assert-P6LocalHydratedPath $target {param($p)@{Canonical=$p;Attributes=0x420;Tag=[uint32]2415919130}}} 'REPARSE_DENIED'
}
foreach($target in @('relative.txt','\\server\share\file','C:\Users\JVPAN\file:stream')){
  Expect-P6PathFailure {Assert-P6LocalHydratedPath $target} 'PATH_FORM'
}
# The consumed supervisor stays byte-for-byte unchanged; r02 embeds the helper
# rather than trusting an external dot-source during the approved invocation.
$old=Join-Path $repo 'tools/package6-client-server-rules-local-run.ps1'
if((Get-FileHash -LiteralPath $old).Hash.ToLowerInvariant() -cne 'a32a8a8d38ec133a906174e6a0cf24daf3984b811c8a99443040a50a1f85547a'){throw 'CONSUMED_SUPERVISOR_CHANGED'}
$helper=[IO.File]::ReadAllText($file);$successor=[IO.File]::ReadAllText((Join-Path $repo 'tools/package6-client-server-rules-local-run-r02.ps1'))
if(-not $successor.Contains($helper) -or -not $successor.Contains("Join-Path `$repo 'tools\package6-client-server-rules-local-run-r02.ps1'")){throw 'EMBEDDED_HELPER_MISMATCH'}
$script:checks++
if($CheckActualMetadata){
  foreach($target in @($file,(Join-Path $repo 'tools/package6-client-server-rules-local-run-r02.ps1'),
    'C:\Users\JVPAN\AppData\Local\Temp','C:\Users\JVPAN\.cache',
    'C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe',
    'C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\jdk-21.0.12.1-verified\jdk-21.0.12.1+1\bin\java.exe')){
    $null=Assert-P6LocalHydratedPath $target
    $meta=Get-P6PathMetadata $target
    Write-Output ("METADATA_PASS|$target|ATTR_"+$meta.Attributes.ToString('x8')+'|TAG_'+$meta.Tag.ToString('x8'))
    $script:checks++
  }
}
Write-Output "P6_LOCAL_PATH_CHECKS_PASS|$script:checks|NO_CONTENT_WRITE_NO_HYDRATION_NO_ENGINE"
