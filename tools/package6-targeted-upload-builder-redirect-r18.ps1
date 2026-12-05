[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
  [Parameter(ParameterSetName='Remote',Mandatory=$true)][switch]$InspectRemote,
  [Parameter(ParameterSetName='Offline',Mandatory=$true)][switch]$OfflineTest
)
# R18 is a separate, not-yet-approved attempt: diagnose the handoff and allow
# one validated download. Relative locations must resolve to the SAME origin.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$helper=Join-Path $PSScriptRoot 'package6-targeted-upload-builder-config-r17.ps1'
if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -cne
    '57c0b4e0aba146910507847cf757cedc08c1c004d96cca763c4e931277d49754') {throw 'P6_R18_HELPER_PIN'}
# Inspect only: reuses the frozen R17 validator; its Run/Check are never selected.
$null=. $helper

function Get-P6RedirectSummary {
  param([AllowNull()][string]$Location)
  $summary=[ordered]@{present=$false;characters=0;overR17Length=$false;hasWhitespaceOrControl=$false;
    uriKind='missing';scheme=$null;dnsHost=$null;port=$null;hasUserInfo=$false;hasFragment=$false;
    hasQuery=$false;r17Accepted=$false}
  if ([string]::IsNullOrEmpty($Location)) {return $summary}
  $summary.present=$true;$summary.characters=$Location.Length
  $summary.overR17Length=$Location.Length -gt 8192
  $summary.hasWhitespaceOrControl=$Location -match '[\x00-\x20\x7f]'
  $uri=$null
  if ([Uri]::TryCreate($Location,[UriKind]::RelativeOrAbsolute,[ref]$uri)) {
    if ($uri.IsAbsoluteUri) {
      $summary.uriKind='absolute'
      $summary.scheme=if($uri.Scheme -in @('http','https')){$uri.Scheme}else{'other'}
      $name=$uri.DnsSafeHost
      # Only DNS hostname, never authority/userinfo/path/query/fragment/header.
      if ($name.Length -le 253 -and $name -cmatch '^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$') {
        $summary.dnsHost=$name.ToLowerInvariant()
      }
      $summary.port=$uri.Port;$summary.hasUserInfo=$uri.UserInfo -ne ''
      $summary.hasFragment=$uri.Fragment -ne '';$summary.hasQuery=$uri.Query -ne ''
    } else {$summary.uriKind='relative';$summary.hasQuery=$Location.Contains('?');$summary.hasFragment=$Location.Contains('#')}
  } else {$summary.uriKind='invalid'}
  try {$null=Get-P6R17Redirect $Location;$summary.r17Accepted=$true} catch {}
  return $summary
}

function Resolve-P6R18Redirect {
  param([string]$Location,[Uri]$Original)
  if([string]::IsNullOrEmpty($Location) -or $Location.Length -gt 8192 -or
      $Location -match '[\x00-\x20\x7f\\]'){throw 'P6_R18_REDIRECT_DENIED'}
  $candidate=$null
  if(-not [Uri]::TryCreate($Location,[UriKind]::RelativeOrAbsolute,[ref]$candidate)){throw 'P6_R18_REDIRECT_DENIED'}
  $resolvedText=$Location
  if(-not $candidate.IsAbsoluteUri){
    # Reject network-path references even if they happen to name an allowed host.
    if($Location.StartsWith('//')){throw 'P6_R18_REDIRECT_DENIED'}
    $candidate=[Uri]::new($Original,$candidate)
    if($candidate.Scheme -cne $Original.Scheme -or $candidate.DnsSafeHost -cne $Original.DnsSafeHost -or
        $candidate.Port -ne $Original.Port){throw 'P6_R18_REDIRECT_DENIED'}
    $resolvedText=$candidate.AbsoluteUri
  }
  return Get-P6R17Redirect $resolvedText
}

if ($OfflineTest) {
  $secret='synthetic-private-value'
  $absolute=Get-P6RedirectSummary ('https://user:'+ $secret +'@other.example/path/'+$secret+'?signature='+$secret+'#'+$secret)
  if ($absolute.uriKind -cne 'absolute' -or $absolute.dnsHost -cne 'other.example' -or
      -not $absolute.hasUserInfo -or -not $absolute.hasQuery -or -not $absolute.hasFragment -or $absolute.r17Accepted) {throw 'P6_R18_PROJECTION'}
  if (($absolute|ConvertTo-Json -Compress).Contains($secret)) {throw 'P6_R18_SECRET_EXPOSURE'}
  $relative=Get-P6RedirectSummary ('/download?signature='+$secret)
  if ($relative.uriKind -cne 'relative' -or $null -ne $relative.dnsHost -or $relative.r17Accepted -or
      ($relative|ConvertTo-Json -Compress).Contains($secret)) {throw 'P6_R18_RELATIVE_PROJECTION'}
  $long=Get-P6RedirectSummary ('https://storage.googleapis.com/x?signature='+('x'*8192))
  if (-not $long.overR17Length -or $long.r17Accepted -or ($long|ConvertTo-Json -Compress).Length -gt 1024) {throw 'P6_R18_LENGTH_PROJECTION'}
  $missing=Get-P6RedirectSummary $null
  if ($missing.present -or $missing.uriKind -cne 'missing') {throw 'P6_R18_MISSING_PROJECTION'}
  Write-Output 'P6_R18_OFFLINE_PASS|4';return
}
if (-not $InspectRemote) {Write-Output 'P6_R18_PREPARED_NOT_EXECUTED';return}
if ($PSVersionTable.PSVersion.Major -ne 7) {throw 'P6_R18_HOST'}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ($root -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB') {throw 'P6_R18_ROOT'}
$receiptPath=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_REDIRECT_2026_11_12_R18.json'
$bodyPath=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_REDIRECT_2026_11_12_R18_BODY.json'
if ((Test-Path -LiteralPath $receiptPath) -or (Test-Path -LiteralPath $bodyPath)) {throw 'P6_R18_ALREADY_USED'}
$record=[ordered]@{attempt='R18';state='STARTED';startedUtc=[DateTime]::UtcNow.ToString('o');
  dispatches=0;initialStatus=$null;finalStatus=$null;redirect=$null;redirectFollowed=$false;
  bytes=0;digest=$null;primary=$null;closure=$null}
$identity=[Diagnostics.Process]::GetCurrentProcess()
try {$record.processId=$PID;$record.processStartUtc=$identity.StartTime.ToUniversalTime().ToString('o')} finally {$identity.Dispose()}
$receipt=$null;$handler=$null;$client=$null;$request=$null;$response=$null;$timer=$null;$stream=$null;$output=$null;$destination=$null
try {
  $receipt=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $marker=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress))
  $receipt.Write($marker,0,$marker.Length);$receipt.Flush($true)
  Write-Output "P6_R18_STARTED|PID=$PID"
  $timer=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  $handler=[Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect=$false;$handler.UseCookies=$false;$handler.UseProxy=$false
  $handler.UseDefaultCredentials=$false;$handler.Credentials=$null;$handler.AutomaticDecompression=[Net.DecompressionMethods]::None
  $handler.MaxResponseHeadersLength=64
  $client=[Net.Http.HttpClient]::new($handler,$false);$client.Timeout=[Threading.Timeout]::InfiniteTimeSpan
  $original=[Uri]::new('https://us-central1-docker.pkg.dev/v2/serverless-runtimes/google-22-full/builder/nodejs/blobs/sha256:d60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61')
  $destination=$original
  for($hop=0;$hop -lt 2;$hop++){
    $timer.Token.ThrowIfCancellationRequested()
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$destination)
    $request.Version=[Version]::new(1,1);$request.VersionPolicy=[Net.Http.HttpVersionPolicy]::RequestVersionExact
    $request.Headers.Accept.ParseAdd('application/json');$request.Headers.ConnectionClose=$true
    $record.dispatches++
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$timer.Token).GetAwaiter().GetResult()
    $status=[int]$response.StatusCode
    if($hop -eq 0){$record.initialStatus=$status}
    $record.finalStatus=$status
    if($status -eq 302 -and $hop -eq 0){
      $location=if($null -eq $response.Headers.Location){$null}else{$response.Headers.Location.OriginalString}
      $record.redirect=Get-P6RedirectSummary $location
      try{$destination=Resolve-P6R18Redirect $location $original}finally{$location=$null}
      $response.Dispose();$response=$null;$request.Dispose();$request=$null
      $record.redirectFollowed=$true;continue
    }
    if($status -ne 200){throw 'P6_R18_HTTP'}
    break
  }
  if($record.finalStatus -ne 200){throw 'P6_R18_HTTP'}
  $length=$response.Content.Headers.ContentLength
  if($null -ne $length -and $length -ne 17443){throw 'P6_R18_LENGTH_HEADER'}
  $stream=$response.Content.ReadAsStreamAsync($timer.Token).GetAwaiter().GetResult()
  $bytes=Read-P6CappedBody $stream $timer.Token;$record.bytes=$bytes.Length
  $record.digest=Confirm-P6ConfigBytes $bytes 17443 'd60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61'
  $timer.Token.ThrowIfCancellationRequested()
  $output=[IO.File]::Open($bodyPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $output.Write($bytes,0,$bytes.Length);$output.Flush($true);$record.state='VERIFIED_PUBLIC_CONFIG_ONLY'
} catch {
  $record.state='STOPPED_EVIDENCE_RETAINED'
  $record.primary=if($_.Exception.Message -cmatch '^P6_(?:R18|CONFIG)_[A-Z_]+$'){$_.Exception.Message}else{'P6_R18_TRANSPORT_OR_LOCAL_FAILURE'}
} finally {
  $destination=$null
  foreach($owned in @($output,$stream,$response,$request,$client,$handler,$timer)) {
    if($null -ne $owned){try{$owned.Dispose()}catch{$record.closure='P6_R18_CLOSE_FAILED'}}
  }
  if($null -ne $receipt){
    try {
      $record.finishedUtc=[DateTime]::UtcNow.ToString('o')
      $final=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress))
      if($final.Length -gt 8192){throw 'P6_R18_RECEIPT_CAP'}
      $receipt.Position=0;$receipt.SetLength(0);$receipt.Write($final,0,$final.Length);$receipt.Flush($true)
    }catch{$record.closure='P6_R18_RECEIPT_FAILED'}
    finally{try{$receipt.Dispose()}catch{$record.closure='P6_R18_RECEIPT_CLOSE_FAILED'}}
  }
}
if($record.state -ne 'VERIFIED_PUBLIC_CONFIG_ONLY' -or $null -ne $record.closure){Write-Output 'P6_R18_STOPPED_EVIDENCE_RETAINED';exit 1}
Write-Output 'P6_R18_VERIFIED_PUBLIC_CONFIG_ONLY'
