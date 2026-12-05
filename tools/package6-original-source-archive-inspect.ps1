param([string]$ArchivePath)

# Local, read-only inspection. No download, extraction, imports from the archive,
# dependency resolution, or application execution. Real-input pins are from R07.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-P6Digest([byte[]]$Bytes, [string]$Algorithm) {
  $hash = if ($Algorithm -eq 'MD5') { [Security.Cryptography.MD5]::Create() }
    elseif ($Algorithm -eq 'SHA256') { [Security.Cryptography.SHA256]::Create() }
    else { throw 'ARCHIVE_HASH_ALGORITHM' }
  try {
    $digest = $hash.ComputeHash($Bytes)
    if ($Algorithm -eq 'MD5') { return [Convert]::ToBase64String($digest) }
    return [Convert]::ToHexString($digest).ToLowerInvariant()
  } finally { $hash.Dispose() }
}

function Get-P6Crc32c([byte[]]$Bytes) {
  [uint32]$crc = [uint32]::MaxValue
  foreach ($b in $Bytes) {
    $crc = $crc -bxor $b
    for ($bit = 0; $bit -lt 8; $bit++) {
      if (($crc -band 1) -ne 0) { $crc = ($crc -shr 1) -bxor [uint32]2197175160 }
      else { $crc = $crc -shr 1 }
    }
  }
  $crc = $crc -bxor [uint32]::MaxValue
  $result = [BitConverter]::GetBytes($crc)
  if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($result) }
  [Convert]::ToBase64String($result)
}

function Get-P6ArchiveManifest([byte[]]$Bytes, [long]$ExpectedSize,
  [string]$ExpectedMd5, [string]$ExpectedCrc32c) {
  # The parameterized pure function admits synthetic tests. The file reader
  # below hard-codes the real archive identity and does not accept replacement pins.
  if ($null -eq $Bytes -or $Bytes.Length -ne $ExpectedSize -or
      $Bytes.Length -lt 22 -or $Bytes.Length -gt 65536) { throw 'ARCHIVE_SIZE' }
  if ((Get-P6Digest $Bytes 'MD5') -cne $ExpectedMd5) { throw 'ARCHIVE_MD5' }
  if ((Get-P6Crc32c $Bytes) -cne $ExpectedCrc32c) { throw 'ARCHIVE_CRC32C' }
  $inputStream = [IO.MemoryStream]::new($Bytes, $false)
  $zip = $null
  try {
    $zip = [IO.Compression.ZipArchive]::new($inputStream, [IO.Compression.ZipArchiveMode]::Read, $true)
    if ($zip.Entries.Count -lt 1 -or $zip.Entries.Count -gt 128) { throw 'ARCHIVE_ENTRY_COUNT' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [long]$total = 0
    # Validate the whole directory before decompressing any member. Adapted from
    # the retained P8 ZipArchive manifest checks; no P8 runner is loaded or changed.
    foreach ($entry in $zip.Entries) {
      $name = $entry.FullName
      $directory = $name.EndsWith('/')
      $trimmed = $name.TrimEnd('/')
      $parts = $trimmed.Split('/')
      if ($name -cnotmatch '^[A-Za-z0-9._/-]{1,240}$' -or $name.StartsWith('/') -or
          @($parts | Where-Object { $_ -in @('', '.', '..') -or $_ -match '[. ]$' -or
            $_.Split('.')[0] -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$' }).Count -gt 0 -or
          -not $seen.Add($trimmed)) { throw 'ARCHIVE_PATH' }
      $kind = ([long]$entry.ExternalAttributes -shr 16) -band 0xF000
      if ($kind -notin @(0, 0x4000, 0x8000) -or ($kind -eq 0x4000 -and -not $directory) -or
          ($kind -eq 0x8000 -and $directory)) { throw 'ARCHIVE_ENTRY_TYPE' }
      if ($entry.Length -lt 0 -or $entry.Length -gt 1048576 -or
          ($directory -and $entry.Length -ne 0)) { throw 'ARCHIVE_MEMBER_SIZE' }
      $total += $entry.Length
      if ($total -gt 4194304) { throw 'ARCHIVE_TOTAL_SIZE' }
    }
    foreach ($entry in $zip.Entries) {
      $parts = $entry.FullName.TrimEnd('/').Split('/')
      for ($i = 1; $i -lt $parts.Length; $i++) {
        $parent = $parts[0..($i - 1)] -join '/'
        if (@($zip.Entries | Where-Object { $_.FullName -ieq $parent }).Count -gt 0) { throw 'ARCHIVE_PATH' }
      }
    }
    $manifest = @()
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    foreach ($entry in $zip.Entries) {
      if ($entry.FullName.EndsWith('/')) { continue }
      $stream = $entry.Open()
      $memory = [IO.MemoryStream]::new()
      try {
        $buffer = [byte[]]::new(8192)
        [long]$readTotal = 0
        while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
          $readTotal += $count
          if ($readTotal -gt $entry.Length -or $readTotal -gt 1048576) { throw 'ARCHIVE_EXPANSION' }
          $memory.Write($buffer, 0, $count)
        }
        if ($readTotal -ne $entry.Length) { throw 'ARCHIVE_EXPANSION' }
        $content = $memory.ToArray()
        $row = [ordered]@{name=$entry.FullName; size=$readTotal; sha256=(Get-P6Digest $content 'SHA256')}
        # Only known review inputs get text normalization; no plaintext is output.
        if ($entry.FullName -cin @('index.js','package.json','pnpm-lock.yaml','package-lock.json')) {
          $text = $utf8.GetString($content)
          $row.lfSha256 = Get-P6Digest ($utf8.GetBytes($text.Replace("`r`n", "`n"))) 'SHA256'
        }
        $manifest += [pscustomobject]$row
      } finally { $memory.Dispose(); $stream.Dispose() }
    }
    [pscustomobject]@{state='CHECKSUMS_AND_BOUNDED_MANIFEST_VERIFIED'; size=$Bytes.Length;
      md5=$ExpectedMd5; crc32c=$ExpectedCrc32c; sha256=(Get-P6Digest $Bytes 'SHA256');
      entryCount=$zip.Entries.Count; expandedBytes=$total; members=$manifest;
      contentsExecuted=$false; extracted=$false; sourceImageEquivalence=$false}
  } catch {
    if ($_.Exception.Message -cmatch '^ARCHIVE_[A-Z0-9_]+$') { throw }
    throw 'ARCHIVE_INVALID'
  } finally { if ($null -ne $zip) { $zip.Dispose() }; $inputStream.Dispose() }
}

function Read-P6OriginalSourceArchive([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path) -or -not [IO.Path]::IsPathFullyQualified($Path)) { throw 'ARCHIVE_LOCAL_PATH' }
  $fullPath = [IO.Path]::GetFullPath($Path)
  $item = Get-Item -LiteralPath $fullPath -Force
  if ($item.PSIsContainer -or $item.Length -ne 57133) { throw 'ARCHIVE_LOCAL_SIZE' }
  $ancestor = $item
  while ($null -ne $ancestor) {
    if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ARCHIVE_LOCAL_LINK' }
    $ancestor = if ($ancestor -is [IO.FileInfo]) { $ancestor.Directory } else { $ancestor.Parent }
  }
  $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  try {
    if ($stream.Length -ne 57133) { throw 'ARCHIVE_LOCAL_SIZE' }
    $bytes = [byte[]]::new(57133)
    $stream.ReadExactly($bytes)
    if ($stream.ReadByte() -ne -1) { throw 'ARCHIVE_LOCAL_SIZE' }
    Get-P6ArchiveManifest $bytes 57133 'r/Vg6bMGs/xOFyJDF49nww==' '5nLomA=='
  } finally { $stream.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
  try {
    $result = Read-P6OriginalSourceArchive $ArchivePath | ConvertTo-Json -Depth 8 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($result) -gt 65536) { throw 'ARCHIVE_OUTPUT_LIMIT' }
    Write-Output $result
  } catch {
    if ($_.Exception.Message -cmatch '^ARCHIVE_[A-Z0-9_]+$') { Write-Error $_.Exception.Message }
    else { Write-Error 'ARCHIVE_LOCAL_READ_FAILED' }
    exit 1
  }
}
