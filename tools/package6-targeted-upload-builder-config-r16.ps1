[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
  [Parameter(ParameterSetName='Execute',Mandatory=$true)][switch]$Execute,
  [Parameter(ParameterSetName='SelfTest',Mandatory=$true)][switch]$SelfTest
)

# Prepared reader only. Execution requires the separate exact R16 approval.
# One public JSON configuration, not an image/layer pull or SDK invocation.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Confirm-P6ConfigBytes {
  param([byte[]]$Bytes, [int]$ExpectedLength, [string]$ExpectedSha256)
  if ($null -eq $Bytes -or $Bytes.Length -ne $ExpectedLength) { throw 'P6_CONFIG_SIZE' }
  $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
  if ($digest -cne $ExpectedSha256) { throw 'P6_CONFIG_DIGEST' }
  $utf8 = [Text.UTF8Encoding]::new($false, $true)
  $parsed = ConvertFrom-Json -InputObject $utf8.GetString($Bytes) -AsHashtable -Depth 64
  if ($parsed -isnot [System.Collections.IDictionary] -or -not $parsed.Contains('config') -or
      $parsed.config -isnot [System.Collections.IDictionary]) { throw 'P6_CONFIG_SHAPE' }
  return $digest
}

function Read-P6CappedBody {
  param([IO.Stream]$Stream, [Threading.CancellationToken]$Token)
  $memory = [IO.MemoryStream]::new()
  try {
    $buffer = [byte[]]::new(4096)
    while ($true) {
      $Token.ThrowIfCancellationRequested()
      $count = $Stream.ReadAsync($buffer, 0, $buffer.Length, $Token).GetAwaiter().GetResult()
      if ($count -eq 0) { break }
      if ($memory.Length + $count -gt 65536) { throw 'P6_CONFIG_CAP' }
      $memory.Write($buffer, 0, $count)
    }
    return ,$memory.ToArray()
  } finally { $memory.Dispose() }
}

if ($SelfTest) {
  # Built-in memory operations only; this branch never constructs an HTTP client.
  $fixture = [Text.Encoding]::UTF8.GetBytes('{"config":{"Env":[],"Labels":{}}}')
  $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($fixture)).ToLowerInvariant()
  $checks = 0
  if ((Confirm-P6ConfigBytes $fixture $fixture.Length $digest) -cne $digest) { throw 'SELFTEST_VALID' }
  $checks++
  foreach ($case in @('size','digest','json','shape')) {
    $bytes = $fixture; $length = $fixture.Length; $expected = $digest
    switch ($case) {
      'size' { $length++ }
      'digest' { $expected = '0' * 64 }
      'json' { $bytes = [Text.Encoding]::UTF8.GetBytes('{') }
      'shape' { $bytes = [Text.Encoding]::UTF8.GetBytes('{"config":null}') }
    }
    if ($case -in @('json','shape')) {
      $length = $bytes.Length
      $expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    }
    $denied = $false
    try { $null = Confirm-P6ConfigBytes $bytes $length $expected } catch { $denied = $true }
    if (-not $denied) { throw 'SELFTEST_DENIAL' }
    $checks++
  }
  foreach ($length in @(65536,65537)) {
    $memory = [IO.MemoryStream]::new([byte[]]::new($length),$false)
    $denied = $false
    try { $read = Read-P6CappedBody $memory ([Threading.CancellationToken]::None) }
    catch { if ($_.Exception.Message -cne 'P6_CONFIG_CAP') { throw }; $denied = $true }
    finally { $memory.Dispose() }
    if (($length -eq 65537) -ne $denied) { throw 'SELFTEST_CAP' }
    if (-not $denied -and $read.Length -ne $length) { throw 'SELFTEST_READ' }
    $checks++
  }
  $cancel = [Threading.CancellationTokenSource]::new(); $cancel.Cancel()
  $memory = [IO.MemoryStream]::new($fixture,$false); $denied = $false
  try { $null = Read-P6CappedBody $memory $cancel.Token } catch { $denied = $true }
  finally { $memory.Dispose(); $cancel.Dispose() }
  if (-not $denied) { throw 'SELFTEST_CANCEL' }
  $checks++
  Write-Output "P6_CONFIG_OFFLINE_PASS|$checks"
  return
}

if (-not $Execute) { Write-Output 'P6_CONFIG_R16_PREPARED_NOT_EXECUTED'; return }
if ($PSVersionTable.PSVersion.Major -ne 7) { throw 'P6_CONFIG_HOST' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ($root -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB') { throw 'P6_CONFIG_ROOT' }
$receiptPath = Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_CONFIG_2026_11_12_R16.json'
$bodyPath = Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_CONFIG_2026_11_12_R16_BODY.json'
if ([IO.File]::Exists($receiptPath) -or [IO.File]::Exists($bodyPath)) { throw 'P6_CONFIG_ALREADY_USED' }
$record = [ordered]@{attempt='R16'; state='STARTED'; startedUtc=[DateTime]::UtcNow.ToString('o'); requests=0; status=$null; bytes=0; digest=$null; primary=$null; closure=$null}
$processIdentity = [Diagnostics.Process]::GetCurrentProcess()
try {
  $record.processId = $PID
  $record.processStartUtc = $processIdentity.StartTime.ToUniversalTime().ToString('o')
} finally { $processIdentity.Dispose() }
$receipt = $null; $handler = $null; $client = $null; $request = $null; $response = $null; $stream = $null; $timer = $null; $output = $null
try {
  # Exclusive create and flushed marker precede the single dispatch.
  $receipt = [IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $marker = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Compress))
  $receipt.Write($marker,0,$marker.Length); $receipt.Flush($true)
  Write-Output "P6_CONFIG_R16_STARTED|PID=$PID"
  $timer = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  $handler = [Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false; $handler.UseCookies = $false
  $handler.UseProxy = $false; $handler.UseDefaultCredentials = $false; $handler.Credentials = $null
  $handler.AutomaticDecompression = [Net.DecompressionMethods]::None
  $client = [Net.Http.HttpClient]::new($handler,$false)
  $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
  $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,
    'https://us-central1-docker.pkg.dev/v2/serverless-runtimes/google-22-full/builder/nodejs/blobs/sha256:d60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61')
  $request.Version = [Version]::new(1,1)
  $request.VersionPolicy = [Net.Http.HttpVersionPolicy]::RequestVersionExact
  $request.Headers.Accept.ParseAdd('application/json')
  $record.requests = 1
  $response = $client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$timer.Token).GetAwaiter().GetResult()
  $record.status = [int]$response.StatusCode
  if ($record.status -ne 200) { throw 'P6_CONFIG_HTTP' }
  $length = $response.Content.Headers.ContentLength
  if ($null -ne $length -and $length -ne 17443) { throw 'P6_CONFIG_LENGTH_HEADER' }
  $stream = $response.Content.ReadAsStreamAsync($timer.Token).GetAwaiter().GetResult()
  $bytes = Read-P6CappedBody $stream $timer.Token
  $record.bytes = $bytes.Length
  $record.digest = Confirm-P6ConfigBytes $bytes 17443 'd60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61'
  $timer.Token.ThrowIfCancellationRequested()
  $output = [IO.File]::Open($bodyPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $output.Write($bytes,0,$bytes.Length); $output.Flush($true)
  $record.state = 'VERIFIED_PUBLIC_CONFIG_ONLY'
} catch {
  $record.state = 'STOPPED_EVIDENCE_RETAINED'
  # Never retain exception text, response headers, redirect URLs or auth challenges.
  $record.primary = if ($_.Exception.Message -cmatch '^P6_CONFIG_[A-Z_]+$') { $_.Exception.Message } else { 'P6_CONFIG_TRANSPORT_OR_LOCAL_FAILURE' }
} finally {
  foreach ($owned in @($output,$stream,$response,$request,$client,$handler,$timer)) {
    if ($null -ne $owned) { try { $owned.Dispose() } catch { $record.closure = 'P6_CONFIG_CLOSE_FAILED' } }
  }
  if ($null -ne $receipt) {
    try {
      $record.finishedUtc = [DateTime]::UtcNow.ToString('o')
      $final = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Compress))
      if ($final.Length -gt 8192) { throw 'P6_CONFIG_RECEIPT_CAP' }
      $receipt.Position=0; $receipt.SetLength(0); $receipt.Write($final,0,$final.Length); $receipt.Flush($true)
    } catch { $record.closure = 'P6_CONFIG_RECEIPT_FAILED' }
    finally { try { $receipt.Dispose() } catch { $record.closure = 'P6_CONFIG_RECEIPT_CLOSE_FAILED' } }
  }
}
if ($record.state -ne 'VERIFIED_PUBLIC_CONFIG_ONLY' -or $null -ne $record.closure) {
  Write-Output 'P6_CONFIG_R16_STOPPED_EVIDENCE_RETAINED'; exit 1
}
Write-Output 'P6_CONFIG_R16_VERIFIED_PUBLIC_CONFIG_ONLY'
