[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
  [Parameter(ParameterSetName='Run',Mandatory=$true)][switch]$Run,
  [Parameter(ParameterSetName='Check',Mandatory=$true)][switch]$Check
)
# Fresh R17 approval only. The consumed R16 reader and evidence stay unchanged.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$helper = Join-Path $PSScriptRoot 'package6-targeted-upload-builder-config-r16.ps1'
if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -cne
    '3b8a680a37077a8f332004a0d085d77fe39b48ae1c9ae6929eb939e54a61f939') { throw 'P6_R17_HELPER_PIN' }
# Inspect mode defines the existing capped-body/integrity helpers without IO or
# HTTP initialization. Distinct Run/Check names cannot activate R16's Execute.
$null = . $helper

function Get-P6R17Redirect {
  param([string]$Location)
  $uri=$null
  if ([string]::IsNullOrEmpty($Location) -or $Location.Length -gt 8192 -or
      $Location -match '[\x00-\x20\x7f]' -or
      -not [Uri]::TryCreate($Location,[UriKind]::Absolute,[ref]$uri)) { throw 'P6_R17_REDIRECT_DENIED' }
  $hostName=$uri.DnsSafeHost.ToLowerInvariant()
  $hostAllowed=$hostName -in @('us-central1-docker.pkg.dev','storage.googleapis.com','artifactregistry.googleapis.com') -or
    $hostName -cmatch '^[a-z0-9][a-z0-9.-]*\.(?:storage\.googleapis\.com|googleusercontent\.com)$'
  if ($uri.Scheme -cne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -ne '' -or
      $uri.Fragment -ne '' -or $uri.IsLoopback -or -not $hostAllowed) { throw 'P6_R17_REDIRECT_DENIED' }
  return $uri
}

if ($Check) {
  # Only URI validation; no HTTP objects, files, credentials or original tests.
  foreach ($location in @('https://us-central1-docker.pkg.dev/artifacts-downloads/example',
      'https://storage.googleapis.com/example/config','https://example.storage.googleapis.com/config',
      'https://artifactregistry.googleapis.com/example','https://example.googleusercontent.com/config')) {
    $accepted=Get-P6R17Redirect $location
    if ($accepted.OriginalString -cne $location) { throw 'P6_R17_VALID_TARGET' }
  }
  foreach ($location in @('http://storage.googleapis.com/x','https://storage.googleapis.com.evil.example/x',
      'https://evil.example/x','https://localhost/x','https://127.0.0.1/x','https://storage.googleapis.com:444/x',
      'https://user@storage.googleapis.com/x','/relative','file:///C:/secret','https://storage.googleapis.com/x#fragment',
      "https://storage.googleapis.com/x`n",('https://storage.googleapis.com/'+('x'*8192)))) {
    $denied=$false;try {$null=Get-P6R17Redirect $location} catch {$denied=$true}
    if (-not $denied) { throw 'P6_R17_INVALID_TARGET' }
  }
  $signed='https://storage.googleapis.com/example/config?synthetic-signature=%2F%2B%3D&part=1'
  if ((Get-P6R17Redirect $signed).OriginalString -cne $signed) { throw 'P6_R17_QUERY_CHANGED' }
  Write-Output 'P6_R17_OFFLINE_PASS|3';return
}
if (-not $Run) { Write-Output 'P6_R17_PREPARED_NOT_EXECUTED';return }
if ($PSVersionTable.PSVersion.Major -ne 7) { throw 'P6_R17_HOST' }
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ($root -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB') { throw 'P6_R17_ROOT' }
$receiptPath=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_CONFIG_2026_11_12_R17.json'
$bodyPath=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_CONFIG_2026_11_12_R17_BODY.json'
if ((Test-Path -LiteralPath $receiptPath) -or (Test-Path -LiteralPath $bodyPath)) { throw 'P6_R17_ALREADY_USED' }
$record=[ordered]@{attempt='R17';state='STARTED';startedUtc=[DateTime]::UtcNow.ToString('o');
  dispatches=0;initialStatus=$null;finalStatus=$null;redirectFollowed=$false;bytes=0;digest=$null;primary=$null;closure=$null}
$identity=[Diagnostics.Process]::GetCurrentProcess()
try {$record.processId=$PID;$record.processStartUtc=$identity.StartTime.ToUniversalTime().ToString('o')} finally {$identity.Dispose()}
$receipt=$null;$handler=$null;$client=$null;$request=$null;$response=$null;$stream=$null;$timer=$null;$output=$null;$destination=$null
try {
  $receipt=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $marker=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress))
  $receipt.Write($marker,0,$marker.Length);$receipt.Flush($true)
  Write-Output "P6_R17_STARTED|PID=$PID"
  $timer=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  $handler=[Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect=$false;$handler.UseCookies=$false;$handler.UseProxy=$false
  $handler.UseDefaultCredentials=$false;$handler.Credentials=$null;$handler.AutomaticDecompression=[Net.DecompressionMethods]::None
  $client=[Net.Http.HttpClient]::new($handler,$false);$client.Timeout=[Threading.Timeout]::InfiniteTimeSpan
  $destination=[Uri]::new('https://us-central1-docker.pkg.dev/v2/serverless-runtimes/google-22-full/builder/nodejs/blobs/sha256:d60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61')
  # At most two explicit GETs: fixed original, then one validated 302 Location.
  # Fresh request objects; no auth, referrer or response header is forwarded.
  for ($hop=0;$hop -lt 2;$hop++) {
    $timer.Token.ThrowIfCancellationRequested()
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$destination)
    $request.Version=[Version]::new(1,1);$request.VersionPolicy=[Net.Http.HttpVersionPolicy]::RequestVersionExact
    $request.Headers.Accept.ParseAdd('application/json');$request.Headers.ConnectionClose=$true
    $record.dispatches++
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$timer.Token).GetAwaiter().GetResult()
    $status=[int]$response.StatusCode
    if ($hop -eq 0) {$record.initialStatus=$status}
    $record.finalStatus=$status
    if ($status -eq 302 -and $hop -eq 0) {
      $destination=Get-P6R17Redirect ($response.Headers.Location.OriginalString)
      $response.Dispose();$response=$null;$request.Dispose();$request=$null
      $record.redirectFollowed=$true;continue
    }
    if ($status -ne 200) { throw 'P6_R17_HTTP' }
    break
  }
  if ($record.finalStatus -ne 200) { throw 'P6_R17_HTTP' }
  $length=$response.Content.Headers.ContentLength
  if ($null -ne $length -and $length -ne 17443) { throw 'P6_R17_LENGTH_HEADER' }
  $stream=$response.Content.ReadAsStreamAsync($timer.Token).GetAwaiter().GetResult()
  $bytes=Read-P6CappedBody $stream $timer.Token;$record.bytes=$bytes.Length
  $record.digest=Confirm-P6ConfigBytes $bytes 17443 'd60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61'
  $timer.Token.ThrowIfCancellationRequested()
  $output=[IO.File]::Open($bodyPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $output.Write($bytes,0,$bytes.Length);$output.Flush($true);$record.state='VERIFIED_PUBLIC_CONFIG_ONLY'
} catch {
  $record.state='STOPPED_EVIDENCE_RETAINED'
  $record.primary=if ($_.Exception.Message -cmatch '^P6_(?:R17|CONFIG)_[A-Z_]+$') {$_.Exception.Message} else {'P6_R17_TRANSPORT_OR_LOCAL_FAILURE'}
} finally {
  # The possibly signed download URL exists only in memory; never serialize it,
  # headers, auth challenges, exception details, environment or command lines.
  $destination=$null
  foreach ($owned in @($output,$stream,$response,$request,$client,$handler,$timer)) {
    if ($null -ne $owned) {try {$owned.Dispose()} catch {$record.closure='P6_R17_CLOSE_FAILED'}}
  }
  if ($null -ne $receipt) {
    try {
      $record.finishedUtc=[DateTime]::UtcNow.ToString('o')
      $final=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress))
      if ($final.Length -gt 8192) {throw 'P6_R17_RECEIPT_CAP'}
      $receipt.Position=0;$receipt.SetLength(0);$receipt.Write($final,0,$final.Length);$receipt.Flush($true)
    } catch {$record.closure='P6_R17_RECEIPT_FAILED'}
    finally {try {$receipt.Dispose()} catch {$record.closure='P6_R17_RECEIPT_CLOSE_FAILED'}}
  }
}
if ($record.state -ne 'VERIFIED_PUBLIC_CONFIG_ONLY' -or $null -ne $record.closure) {Write-Output 'P6_R17_STOPPED_EVIDENCE_RETAINED';exit 1}
Write-Output 'P6_R17_VERIFIED_PUBLIC_CONFIG_ONLY'
