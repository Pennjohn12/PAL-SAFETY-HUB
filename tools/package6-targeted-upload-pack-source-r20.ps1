[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
  [Parameter(ParameterSetName='Remote',Mandatory=$true)][switch]$ReadSource,
  [Parameter(ParameterSetName='Local',Mandatory=$true)][switch]$LocalCheck
)
# Source inspection only. R20 execution requires its own exact approval.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$r20CheckRequested=[bool]$LocalCheck
$r20ReadRequested=[bool]$ReadSource
$helper=Join-Path $PSScriptRoot 'package6-targeted-upload-image-metadata-r19.ps1'
if((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -cne
  '5adeefb3d1337ebb8abd8d99a24a83041e6aeb6d77a88ee902cc87e011498707'){throw 'P6_R20_HELPER_PIN'}
$null=. $helper # Default Inspect only; no HTTP or output files.
$layerDigest='9776b10d5c8ce012fdd69a7333e5d2d09a7984ee016f8fb0220f12abf0586405'
$tarDigest='e974a3d22a461a62400cba35153db435057cef942faf089f33b8a603f088fbb3'
function Get-P6PackSource {
  param([byte[]]$Compressed,[string]$ExpectedCompressed,[string]$ExpectedTar,[Threading.CancellationToken]$Token)
  if($Compressed.Length -gt 65536 -or
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Compressed)).ToLowerInvariant() -cne $ExpectedCompressed){throw 'P6_R20_COMPRESSED_DIGEST'}
  $memory=$null;$gzip=$null;$tarMemory=$null;$reader=$null;$failure=$null;$parseClosure=$false;$result=$null
  try{
    $memory=[IO.MemoryStream]::new($Compressed,$false)
    $gzip=[IO.Compression.GZipStream]::new($memory,[IO.Compression.CompressionMode]::Decompress,$true)
    $tar=Read-P6CappedBody $gzip $Token # 64KiB decoded cap before archive parsing.
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($tar)).ToLowerInvariant() -cne $ExpectedTar){throw 'P6_R20_TAR_DIGEST'}
    $tarMemory=[IO.MemoryStream]::new($tar,$false)
    $reader=[System.Formats.Tar.TarReader]::new($tarMemory,$true)
    $source=$null;$members=0
    while($null -ne ($entry=$reader.GetNextEntry())){
      $Token.ThrowIfCancellationRequested();$members++
      if($members -gt 8){throw 'P6_R20_MEMBER_CAP'}
      if($entry.EntryType -eq [System.Formats.Tar.TarEntryType]::Directory -and $entry.Name -cin @('.','./','/')){continue}
      if($entry.EntryType -notin @([System.Formats.Tar.TarEntryType]::RegularFile,[System.Formats.Tar.TarEntryType]::V7RegularFile) -or
        $entry.Name -cnotin @('entrypoint.sh','./entrypoint.sh','/entrypoint.sh') -or $null -ne $source -or
        $entry.Length -lt 1 -or $entry.Length -gt 8192){throw 'P6_R20_MEMBER_DENIED'}
      $source=Read-P6CappedBody $entry.DataStream $Token
      if($source.Length -ne $entry.Length -or $source.Length -gt 8192){throw 'P6_R20_SOURCE_SIZE'}
      $text=[Text.UTF8Encoding]::new($false,$true).GetString($source)
      if($text.Contains([char]0)){throw 'P6_R20_SOURCE_TEXT'}
    }
    if($null -eq $source){throw 'P6_R20_SOURCE_MISSING'}
    $result=@{source=$source;decodedBytes=$tar.Length;members=$members;
      sourceSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($source)).ToLowerInvariant()}
  }catch{$failure=$_.Exception}
  finally{foreach($owned in @($reader,$tarMemory,$gzip,$memory)){if($null -ne $owned){try{$owned.Dispose()}catch{$parseClosure=$true}}}}
  if($parseClosure){
    if($null -eq $failure){$failure=[IO.IOException]::new('P6_R20_PARSE_CLOSE_FAILED')}
    $failure.Data['P6R20Closure']=$true
  }
  if($null -ne $failure){throw $failure}
  return $result
}
if($r20CheckRequested){
  # Built-in in-memory tar/gzip fixtures. Never import an SDK or execute a script.
  function New-P6TarFixture {
    param([string[]]$Names,[byte[]]$Payload,[switch]$Link)
    $memory=[IO.MemoryStream]::new();$writer=[System.Formats.Tar.TarWriter]::new($memory,$true)
    try{
      foreach($name in $Names){
        $type=if($Link){[System.Formats.Tar.TarEntryType]::SymbolicLink}else{[System.Formats.Tar.TarEntryType]::RegularFile}
        $entry=[System.Formats.Tar.UstarTarEntry]::new($type,$name)
        $stream=$null
        try{
          if($Link){$entry.LinkName='/other'}else{$stream=[IO.MemoryStream]::new($Payload,$false);$entry.DataStream=$stream}
          $writer.WriteEntry($entry)
        }finally{if($null -ne $stream){$stream.Dispose()}}
      }
    }finally{$writer.Dispose()}
    try{$tar=$memory.ToArray()}finally{$memory.Dispose()}
    $output=[IO.MemoryStream]::new();$gzip=[IO.Compression.GZipStream]::new($output,[IO.Compression.CompressionLevel]::SmallestSize,$true)
    try{$gzip.Write($tar,0,$tar.Length)}finally{$gzip.Dispose()}
    try{$bytes=$output.ToArray()}finally{$output.Dispose()}
    return @{bytes=$bytes;compressed=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant();
      tar=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($tar)).ToLowerInvariant()}
  }
  $payload=[Text.Encoding]::UTF8.GetBytes("#!/bin/sh`nexit 0`n")
  $f=New-P6TarFixture @('entrypoint.sh') $payload
  $parsed=Get-P6PackSource $f.bytes $f.compressed $f.tar ([Threading.CancellationToken]::None)
  if($parsed.source.Length -ne $payload.Length -or $parsed.members -ne 1){throw 'P6_R20_TEST_VALID'}
  $checks=1
  foreach($case in @('path','duplicate','link','text','source-cap','decoded-cap','compressed-hash','tar-hash','cancel')){
    $f=New-P6TarFixture @('entrypoint.sh') $payload;$token=[Threading.CancellationToken]::None;$cancel=$null
    switch($case){
      'path' {$f=New-P6TarFixture @('../entrypoint.sh') $payload}
      'duplicate' {$f=New-P6TarFixture @('entrypoint.sh','entrypoint.sh') $payload}
      'link' {$f=New-P6TarFixture @('entrypoint.sh') $payload -Link}
      'text' {$f=New-P6TarFixture @('entrypoint.sh') ([byte[]]@(255,254))}
      'source-cap' {$f=New-P6TarFixture @('entrypoint.sh') ([byte[]]::new(8193))}
      'decoded-cap' {$f=New-P6TarFixture @('entrypoint.sh') ([byte[]]::new(65537))}
      'compressed-hash' {$f.compressed='0'*64}
      'tar-hash' {$f.tar='0'*64}
      'cancel' {$cancel=[Threading.CancellationTokenSource]::new();$cancel.Cancel();$token=$cancel.Token}
    }
    $denied=$false
    try{$null=Get-P6PackSource $f.bytes $f.compressed $f.tar $token}catch{$denied=$true}
    finally{if($null -ne $cancel){$cancel.Dispose()}}
    if(-not $denied){throw 'P6_R20_TEST_DENIAL'};$checks++
  }
  Write-Output "P6_R20_OFFLINE_PASS|$checks";return
}
if(-not $r20ReadRequested){Write-Output 'P6_R20_PREPARED_NOT_EXECUTED';return}
if($PSVersionTable.PSVersion.Major -ne 7){throw 'P6_R20_HOST'}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if($root -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'){throw 'P6_R20_ROOT'}
$prefix=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_PACK_SOURCE_2026_11_12_R20'
foreach($suffix in @('.json','_LAYER.tar.gz','_ENTRYPOINT.txt')){if(Test-Path -LiteralPath ($prefix+$suffix)){throw 'P6_R20_ALREADY_USED'}}
$record=[ordered]@{attempt='R20';state='STARTED';startedUtc=[DateTime]::UtcNow.ToString('o');
  requests=0;statuses=@();redirect=$null;bytes=0;sha256=$null;decodedBytes=0;members=0;sourceBytes=0;sourceSha256=$null;primary=$null;closure=$null}
$identity=[Diagnostics.Process]::GetCurrentProcess()
try{$record.processId=$PID;$record.processStartUtc=$identity.StartTime.ToUniversalTime().ToString('o')}finally{$identity.Dispose()}
$receipt=$null;$handler=$null;$client=$null;$request=$null;$response=$null;$stream=$null;$timer=$null;$output=$null
try{
  $receipt=[IO.File]::Open(($prefix+'.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $marker=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress -Depth 10))
  $receipt.Write($marker,0,$marker.Length);$receipt.Flush($true);Write-Output "P6_R20_STARTED|PID=$PID"
  $timer=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  $handler=[Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect=$false;$handler.UseCookies=$false;$handler.UseProxy=$false
  $handler.UseDefaultCredentials=$false;$handler.Credentials=$null;$handler.AutomaticDecompression=[Net.DecompressionMethods]::None
  $handler.MaxResponseHeadersLength=64
  $client=[Net.Http.HttpClient]::new($handler,$false);$client.Timeout=[Threading.Timeout]::InfiniteTimeSpan
  $original=[Uri]::new('https://gcr.io/v2/k8s-skaffold/pack/blobs/sha256:'+$layerDigest);$destination=$original
  for($hop=0;$hop -lt 2;$hop++){
    $timer.Token.ThrowIfCancellationRequested()
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$destination)
    $request.Version=[Version]::new(1,1);$request.VersionPolicy=[Net.Http.HttpVersionPolicy]::RequestVersionExact
    $request.Headers.ConnectionClose=$true;$record.requests++
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$timer.Token).GetAwaiter().GetResult()
    $status=[int]$response.StatusCode;$record.statuses+=@($status)
    if($status -eq 302 -and $hop -eq 0){
      $location=if($null -eq $response.Headers.Location){$null}else{$response.Headers.Location.OriginalString}
      $record.redirect=Get-P6RedirectSummary $location
      try{$destination=Resolve-P6ImageRedirect $location $original}finally{$location=$null}
      $response.Dispose();$response=$null;$request.Dispose();$request=$null;continue
    }
    if($status -ne 200){throw 'P6_R20_HTTP'};break
  }
  if($status -ne 200){throw 'P6_R20_HTTP'}
  if($null -ne $response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -ne 1069){throw 'P6_R20_LENGTH'}
  $stream=$response.Content.ReadAsStreamAsync($timer.Token).GetAwaiter().GetResult()
  $bytes=Read-P6CappedBody $stream $timer.Token
  if($bytes.Length -ne 1069){throw 'P6_R20_LENGTH'}
  $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
  if($digest -cne $layerDigest){throw 'P6_R20_COMPRESSED_DIGEST'}
  $headers=$null
  if($response.Headers.TryGetValues('Docker-Content-Digest',[ref]$headers)){
    $values=@($headers);if($values.Count -ne 1 -or $values[0] -cne ('sha256:'+$layerDigest)){throw 'P6_R20_HEADER_DIGEST'}
  }
  # Preserve checksum-verified compressed evidence even if source parsing fails.
  $output=[IO.File]::Open(($prefix+'_LAYER.tar.gz'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $output.Write($bytes,0,$bytes.Length);$output.Flush($true);$output.Dispose();$output=$null
  $record.bytes=$bytes.Length;$record.sha256=$digest
  $source=Get-P6PackSource $bytes $layerDigest $tarDigest $timer.Token
  $record.decodedBytes=$source.decodedBytes;$record.members=$source.members
  $record.sourceBytes=$source.source.Length;$record.sourceSha256=$source.sourceSha256
  $output=[IO.File]::Open(($prefix+'_ENTRYPOINT.txt'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $output.Write($source.source,0,$source.source.Length);$output.Flush($true);$output.Dispose();$output=$null
  $timer.Token.ThrowIfCancellationRequested();$record.state='VERIFIED_PACK_SOURCE_ONLY'
}catch{
  $record.state='STOPPED_EVIDENCE_RETAINED'
  if($_.Exception.Data.Contains('P6R20Closure')){$record.closure='P6_R20_PARSE_CLOSE_FAILED'}
  $record.primary=if($_.Exception.Message -cmatch '^P6_(?:R20|R19|CONFIG)_[A-Z_]+$'){$_.Exception.Message}else{'P6_R20_TRANSPORT_OR_LOCAL_FAILURE'}
}finally{
  $destination=$null
  foreach($owned in @($output,$stream,$response,$request,$client,$handler,$timer)){
    if($null -ne $owned){try{$owned.Dispose()}catch{$record.closure='P6_R20_CLOSE_FAILED'}}
  }
  if($null -ne $receipt){
    try{
      $record.finishedUtc=[DateTime]::UtcNow.ToString('o')
      $final=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress -Depth 10))
      if($final.Length -gt 16384){throw 'P6_R20_RECEIPT_CAP'}
      $receipt.Position=0;$receipt.SetLength(0);$receipt.Write($final,0,$final.Length);$receipt.Flush($true)
    }catch{$record.closure='P6_R20_RECEIPT_FAILED'}
    finally{try{$receipt.Dispose()}catch{$record.closure='P6_R20_RECEIPT_CLOSE_FAILED'}}
  }
}
if($record.state -ne 'VERIFIED_PACK_SOURCE_ONLY' -or $null -ne $record.closure){Write-Output 'P6_R20_STOPPED_EVIDENCE_RETAINED';exit 1}
Write-Output 'P6_R20_VERIFIED_PACK_SOURCE_ONLY'
