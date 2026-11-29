[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
  [Parameter(ParameterSetName='Remote',Mandatory=$true)][switch]$InspectRegistry,
  [Parameter(ParameterSetName='Local',Mandatory=$true)][switch]$LocalCheck
)
# Prepared R19 only. Three fixed public image identities; JSON metadata only.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$helper=Join-Path $PSScriptRoot 'package6-targeted-upload-builder-redirect-r18.ps1'
if((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLowerInvariant() -cne
  'a54e191edf3f6b95f514ee811613af94310c80d627433b939b7a9eccdb6cf7a6'){throw 'P6_R19_HELPER_PIN'}
$null=. $helper # Inspect branches only; reuse capped read and safe URI projection.
$targets=@(
  @{id='pack';repository='k8s-skaffold/pack'},
  @{id='docker';repository='cloud-builders/docker'},
  @{id='run';repository='gae-runtimes/buildpacks/stacks/google-gae-22/run'}
)
function Confirm-P6ImageDescriptor {
  param($Descriptor)
  if($Descriptor -isnot [Collections.IDictionary] -or
    $Descriptor.digest -isnot [string] -or $Descriptor.digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    ($Descriptor.size -isnot [long] -and $Descriptor.size -isnot [int])){throw 'P6_R19_DESCRIPTOR'}
  if($Descriptor.size -lt 1 -or $Descriptor.size -gt 65536){throw 'P6_R19_DESCRIPTOR_SIZE'}
  return @{digest=$Descriptor.digest;size=[long]$Descriptor.size}
}
function Select-P6LinuxManifest {
  param($Index)
  if($Index.schemaVersion -ne 2 -or $Index.mediaType -notin @(
    'application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json')){throw 'P6_R19_INDEX'}
  $matches=@($Index.manifests|Where-Object {
    $_.Contains('platform') -and $_.platform.os -ceq 'linux' -and $_.platform.architecture -ceq 'amd64' -and
    (-not $_.platform.Contains('variant') -or $_.platform.variant -eq '')
  })
  if($matches.Count -ne 1){throw 'P6_R19_PLATFORM'}
  return Confirm-P6ImageDescriptor $matches[0]
}
function Resolve-P6ImageRedirect {
  param([string]$Location,[Uri]$Original)
  if([string]::IsNullOrEmpty($Location) -or $Location.Length -gt 8192 -or $Location -match '[\x00-\x20\x7f\\]'){
    throw 'P6_R19_REDIRECT'
  }
  $uri=$null
  if(-not [Uri]::TryCreate($Location,[UriKind]::RelativeOrAbsolute,[ref]$uri)){throw 'P6_R19_REDIRECT'}
  $text=$Location
  if(-not $uri.IsAbsoluteUri){
    if($Location.StartsWith('//')){throw 'P6_R19_REDIRECT'}
    $uri=[Uri]::new($Original,$uri);$text=$uri.AbsoluteUri
    if($uri.Scheme -cne $Original.Scheme -or $uri.DnsSafeHost -cne $Original.DnsSafeHost -or $uri.Port -ne $Original.Port){throw 'P6_R19_REDIRECT'}
  }
  $name=$uri.DnsSafeHost.ToLowerInvariant()
  $allowed=$name -in @('gcr.io','us-docker.pkg.dev','us-central1-docker.pkg.dev','storage.googleapis.com','artifactregistry.googleapis.com') -or
    $name -cmatch '^[a-z0-9][a-z0-9.-]*\.(?:storage\.googleapis\.com|googleusercontent\.com)$'
  if($text.Length -gt 8192 -or $uri.Scheme -cne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -ne '' -or
    $uri.Fragment -ne '' -or $uri.IsLoopback -or -not $allowed){throw 'P6_R19_REDIRECT'}
  return [Uri]::new($text)
}
function Confirm-P6ImageJson {
  param([byte[]]$Bytes,$Expected,[Net.Http.Headers.HttpResponseHeaders]$Headers)
  $digest='sha256:'+([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant())
  if($null -ne $Expected -and ($Bytes.Length -ne $Expected.size -or $digest -cne $Expected.digest)){throw 'P6_R19_DESCRIPTOR_MISMATCH'}
  $digestHeaders=$null
  if($Headers.TryGetValues('Docker-Content-Digest',[ref]$digestHeaders)){
    $values=@($digestHeaders)
    if($values.Count -ne 1 -or $values[0] -cne $digest){throw 'P6_R19_HEADER_DIGEST'}
  }
  $utf8=[Text.UTF8Encoding]::new($false,$true)
  $json=ConvertFrom-Json -InputObject $utf8.GetString($Bytes) -AsHashtable -Depth 64
  if($json -isnot [Collections.IDictionary]){throw 'P6_R19_JSON'}
  return @{json=$json;digest=$digest}
}
if($LocalCheck){
  $d=@{digest=('sha256:'+('a'*64));size=123}
  $index=@{schemaVersion=2;mediaType='application/vnd.oci.image.index.v1+json';manifests=@(
    @{digest=$d.digest;size=123;platform=@{os='linux';architecture='amd64'}},
    @{digest=('sha256:'+('b'*64));size=456;platform=@{os='linux';architecture='arm64'}})}
  if((Select-P6LinuxManifest $index).digest -cne $d.digest){throw 'P6_R19_TEST_SELECT'}
  foreach($bad in @(@{digest='sha256:../other';size=123},@{digest=$d.digest;size=65537},@{digest=$d.digest;size='123'})){
    $denied=$false;try{$null=Confirm-P6ImageDescriptor $bad}catch{$denied=$true};if(-not $denied){throw 'P6_R19_TEST_DESCRIPTOR'}
  }
  $index.manifests=@($index.manifests[0],$index.manifests[0])
  $denied=$false;try{$null=Select-P6LinuxManifest $index}catch{$denied=$true};if(-not $denied){throw 'P6_R19_TEST_AMBIGUOUS'}
  $base=[Uri]::new('https://gcr.io/v2/example/manifests/latest')
  if((Resolve-P6ImageRedirect '/download?sig=%2F%2B%3D' $base).AbsoluteUri -cne 'https://gcr.io/download?sig=%2F%2B%3D'){throw 'P6_R19_TEST_RELATIVE'}
  $absolute='https://us-docker.pkg.dev/download?sig=%2F%2B%3D'
  if((Resolve-P6ImageRedirect $absolute $base).OriginalString -cne $absolute){throw 'P6_R19_TEST_QUERY'}
  foreach($bad in @('https://gcr.io.evil.example/x','//us-docker.pkg.dev/x','https://europe-docker.pkg.dev/x','http://gcr.io/x','https://user@gcr.io/x')){
    $denied=$false;try{$null=Resolve-P6ImageRedirect $bad $base}catch{$denied=$true};if(-not $denied){throw 'P6_R19_TEST_HOST'}
  }
  $fixture=[Text.Encoding]::UTF8.GetBytes('{"schemaVersion":2}')
  $expected=@{size=$fixture.Length;digest=('sha256:'+([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($fixture)).ToLowerInvariant()))}
  $response=[Net.Http.HttpResponseMessage]::new()
  try{
    $null=$response.Headers.TryAddWithoutValidation('Docker-Content-Digest',$expected.digest)
    if((Confirm-P6ImageJson $fixture $expected $response.Headers).digest -cne $expected.digest){throw 'P6_R19_TEST_INTEGRITY'}
    $null=$response.Headers.Remove('Docker-Content-Digest')
    $null=$response.Headers.TryAddWithoutValidation('Docker-Content-Digest',('sha256:'+('0'*64)))
    $denied=$false;try{$null=Confirm-P6ImageJson $fixture $expected $response.Headers}catch{$denied=$true}
    if(-not $denied){throw 'P6_R19_TEST_HEADER_MISMATCH'}
    $null=$response.Headers.Remove('Docker-Content-Digest');$expected.size++
    $denied=$false;try{$null=Confirm-P6ImageJson $fixture $expected $response.Headers}catch{$denied=$true}
    if(-not $denied){throw 'P6_R19_TEST_BODY_MISMATCH'}
  }finally{$response.Dispose()}
  Write-Output 'P6_R19_OFFLINE_PASS|4';return
}
if(-not $InspectRegistry){Write-Output 'P6_R19_PREPARED_NOT_EXECUTED';return}
if($PSVersionTable.PSVersion.Major -ne 7){throw 'P6_R19_HOST'}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if($root -cne 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'){throw 'P6_R19_ROOT'}
$prefix=Join-Path $root 'PAL_CONTROL/PACKAGE_6_GAP1_IMAGE_METADATA_2026_11_12_R19'
$receiptPath=$prefix+'.json'
$outputs=@($receiptPath)
foreach($target in $targets){foreach($stage in @('tag','manifest','config')){$outputs+=($prefix+'_'+$target.id+'_'+$stage+'.json')}}
foreach($path in $outputs){if(Test-Path -LiteralPath $path){throw 'P6_R19_ALREADY_USED'}}
$record=[ordered]@{attempt='R19';state='STARTED';startedUtc=[DateTime]::UtcNow.ToString('o');dispatches=0;
  bodyBytes=0;reads=@();images=@();activeRead=$null;primary=$null;closure=$null}
$identity=[Diagnostics.Process]::GetCurrentProcess()
try{$record.processId=$PID;$record.processStartUtc=$identity.StartTime.ToUniversalTime().ToString('o')}finally{$identity.Dispose()}
$receipt=$null;$handler=$null;$client=$null;$timer=$null
function Read-P6ImageMetadata {
  param([Uri]$Url,[string]$Id,[string]$Stage,$Expected)
  if($record.reads.Count -ge 9){throw 'P6_R19_READ_CAP'}
  $request=$null;$response=$null;$stream=$null;$output=$null;$destination=$Url
  $row=[ordered]@{id=$Id;stage=$Stage;initialStatus=$null;finalStatus=$null;redirect=$null;bytes=0;sha256=$null}
  $record.activeRead=$row
  try{
    for($hop=0;$hop -lt 2;$hop++){
      $timer.Token.ThrowIfCancellationRequested()
      if($record.dispatches -ge 18){throw 'P6_R19_REQUEST_CAP'}
      $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$destination)
      $request.Version=[Version]::new(1,1);$request.VersionPolicy=[Net.Http.HttpVersionPolicy]::RequestVersionExact
      $request.Headers.Accept.ParseAdd('application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/json')
      $request.Headers.ConnectionClose=$true;$record.dispatches++
      $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$timer.Token).GetAwaiter().GetResult()
      $status=[int]$response.StatusCode;if($hop -eq 0){$row.initialStatus=$status};$row.finalStatus=$status
      if($status -eq 302 -and $hop -eq 0){
        $location=if($null -eq $response.Headers.Location){$null}else{$response.Headers.Location.OriginalString}
        $row.redirect=Get-P6RedirectSummary $location
        try{$destination=Resolve-P6ImageRedirect $location $Url}finally{$location=$null}
        $response.Dispose();$response=$null;$request.Dispose();$request=$null;continue
      }
      if($status -ne 200){throw 'P6_R19_HTTP'}
      break
    }
    if($row.finalStatus -ne 200){throw 'P6_R19_HTTP'}
    $length=$response.Content.Headers.ContentLength
    if($null -ne $length -and $length -gt 65536){throw 'P6_R19_LENGTH'}
    $stream=$response.Content.ReadAsStreamAsync($timer.Token).GetAwaiter().GetResult()
    $bytes=Read-P6CappedBody $stream $timer.Token
    $checked=Confirm-P6ImageJson $bytes $Expected $response.Headers
    $row.bytes=$bytes.Length;$row.sha256=$checked.digest.Substring(7)
    if($record.bodyBytes+$bytes.Length -gt 589824){throw 'P6_R19_BODY_TOTAL'}
    $path=$prefix+'_'+$Id+'_'+$Stage+'.json'
    $output=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $output.Write($bytes,0,$bytes.Length);$output.Flush($true)
    $record.bodyBytes+=$bytes.Length;$record.reads+=@($row);$record.activeRead=$null
    return $checked
  }finally{
    $destination=$null
    foreach($owned in @($output,$stream,$response,$request)){if($null -ne $owned){try{$owned.Dispose()}catch{$record.closure='P6_R19_CLOSE_FAILED'}}}
    if($null -ne $record.closure){throw 'P6_R19_CLOSE_FAILED'}
  }
}
try{
  $receipt=[IO.File]::Open($receiptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $marker=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress -Depth 10))
  $receipt.Write($marker,0,$marker.Length);$receipt.Flush($true);Write-Output "P6_R19_STARTED|PID=$PID"
  $timer=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(90))
  $handler=[Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect=$false;$handler.UseCookies=$false;$handler.UseProxy=$false
  $handler.UseDefaultCredentials=$false;$handler.Credentials=$null;$handler.AutomaticDecompression=[Net.DecompressionMethods]::None
  $handler.MaxResponseHeadersLength=64
  $client=[Net.Http.HttpClient]::new($handler,$false);$client.Timeout=[Threading.Timeout]::InfiniteTimeSpan
  foreach($target in $targets){
    $base='https://gcr.io/v2/'+$target.repository
    $tag=Read-P6ImageMetadata ([Uri]::new($base+'/manifests/latest')) $target.id 'tag' $null
    $manifest=$tag
    if($tag.json.mediaType -in @('application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json')){
      $descriptor=Select-P6LinuxManifest $tag.json
      $manifest=Read-P6ImageMetadata ([Uri]::new($base+'/manifests/'+$descriptor.digest)) $target.id 'manifest' $descriptor
    }
    if($manifest.json.schemaVersion -ne 2 -or $manifest.json.mediaType -notin @('application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json')){throw 'P6_R19_MANIFEST'}
    $configDescriptor=Confirm-P6ImageDescriptor $manifest.json.config
    $config=Read-P6ImageMetadata ([Uri]::new($base+'/blobs/'+$configDescriptor.digest)) $target.id 'config' $configDescriptor
    if($config.json.os -cne 'linux' -or $config.json.architecture -cne 'amd64' -or $config.json.config -isnot [Collections.IDictionary]){throw 'P6_R19_CONFIG_PLATFORM'}
    $record.images+=@(@{id=$target.id;reference=('gcr.io/'+$target.repository+':latest');tagDigest=$tag.digest;linuxManifestDigest=$manifest.digest;configDigest=$config.digest})
  }
  $timer.Token.ThrowIfCancellationRequested();$record.state='VERIFIED_PUBLIC_METADATA_ONLY'
}catch{
  $record.state='STOPPED_EVIDENCE_RETAINED'
  $record.primary=if($_.Exception.Message -cmatch '^P6_(?:R19|CONFIG)_[A-Z_]+$'){$_.Exception.Message}else{'P6_R19_TRANSPORT_OR_LOCAL_FAILURE'}
}finally{
  foreach($owned in @($client,$handler,$timer)){if($null -ne $owned){try{$owned.Dispose()}catch{$record.closure='P6_R19_CLOSE_FAILED'}}}
  if($null -ne $receipt){
    try{
      $record.finishedUtc=[DateTime]::UtcNow.ToString('o')
      $final=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress -Depth 12))
      if($final.Length -gt 16384){throw 'P6_R19_RECEIPT_CAP'}
      $receipt.Position=0;$receipt.SetLength(0);$receipt.Write($final,0,$final.Length);$receipt.Flush($true)
    }catch{$record.closure='P6_R19_RECEIPT_FAILED'}
    finally{try{$receipt.Dispose()}catch{$record.closure='P6_R19_RECEIPT_CLOSE_FAILED'}}
  }
}
if($record.state -ne 'VERIFIED_PUBLIC_METADATA_ONLY' -or $null -ne $record.closure){Write-Output 'P6_R19_STOPPED_EVIDENCE_RETAINED';exit 1}
Write-Output 'P6_R19_VERIFIED_PUBLIC_METADATA_ONLY'
