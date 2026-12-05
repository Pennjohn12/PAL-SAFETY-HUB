$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../tools/package6-original-source-archive-inspect.ps1"
$script:passed = 0

function Check([string]$Name, [scriptblock]$Action) {
  & $Action
  $script:passed++
  Write-Output "PASS $Name"
}
function Require([bool]$Condition) { if (-not $Condition) { throw 'TEST_ASSERTION' } }
function Reject([scriptblock]$Action, [string]$Code) {
  try { & $Action | Out-Null } catch {
    Require ($_.Exception.Message -ceq $Code)
    return
  }
  throw 'TEST_EXPECTED_REJECTION'
}
function New-MemoryZip([object[]]$Entries) {
  $memory = [IO.MemoryStream]::new()
  $zip = [IO.Compression.ZipArchive]::new($memory, [IO.Compression.ZipArchiveMode]::Create, $true)
  try {
    foreach ($record in $Entries) {
      $entry = $zip.CreateEntry($record.name)
      if ($record.Contains('attributes')) { $entry.ExternalAttributes = $record.attributes }
      $stream = $entry.Open()
      try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($record.text)
        $stream.Write($bytes, 0, $bytes.Length)
      } finally { $stream.Dispose() }
    }
  } finally { $zip.Dispose() }
  try { return ,$memory.ToArray() } finally { $memory.Dispose() }
}
function Inspect([byte[]]$Bytes) {
  Get-P6ArchiveManifest $Bytes $Bytes.Length (Get-P6Digest $Bytes 'MD5') (Get-P6Crc32c $Bytes)
}

Check 'CRC32C independent published check vector' {
  Require ((Get-P6Crc32c ([Text.Encoding]::ASCII.GetBytes('123456789'))) -ceq '4waSgw==')
}
Check 'memory ZIP manifest and line-ending-only comparison; no extraction or execution' {
  $bytes = New-MemoryZip @(@{name='index.js';text="export const x = 1;`r`n"}, @{name='package.json';text='{}'})
  $result = Inspect $bytes
  Require ($result.members.Count -eq 2 -and $result.entryCount -eq 2)
  Require (-not $result.extracted -and -not $result.contentsExecuted -and -not $result.sourceImageEquivalence)
  Require ($result.members[0].lfSha256 -ceq (Get-P6Digest ([Text.Encoding]::UTF8.GetBytes("export const x = 1;`n")) 'SHA256'))
  Require ($result.members[0].sha256 -cne $result.members[0].lfSha256)
}
Check 'size and both cloud checksum mismatches stop before ZIP inspection' {
  $bytes = New-MemoryZip @(@{name='index.js';text='x'})
  $md5 = Get-P6Digest $bytes 'MD5'; $crc = Get-P6Crc32c $bytes
  Reject { Get-P6ArchiveManifest $bytes ($bytes.Length + 1) $md5 $crc } 'ARCHIVE_SIZE'
  Reject { Get-P6ArchiveManifest $bytes $bytes.Length 'wrong' $crc } 'ARCHIVE_MD5'
  Reject { Get-P6ArchiveManifest $bytes $bytes.Length $md5 'wrong' } 'ARCHIVE_CRC32C'
}
Check 'unsafe paths and device names rejected' {
  foreach ($name in @('../x','/x','C:/x','a\b','a//b','a/./b','a./b','NUL.txt')) {
    $bytes = New-MemoryZip @(@{name=$name;text='x'})
    Reject { Inspect $bytes } 'ARCHIVE_PATH'
  }
}
Check 'case aliases, directory collisions and file-parent conflicts rejected' {
  foreach ($pair in @(@('A.js','a.js'), @('a/','a'), @('a','a/b'))) {
    $bytes = New-MemoryZip @(@{name=$pair[0];text=''}, @{name=$pair[1];text=''})
    Reject { Inspect $bytes } 'ARCHIVE_PATH'
  }
}
Check 'symlink member rejected without following it' {
  $bytes = New-MemoryZip @(@{name='link';text='target';attributes=[int]-1577123840})
  Reject { Inspect $bytes } 'ARCHIVE_ENTRY_TYPE'
}
Check 'entry count and expanded byte budgets fail closed' {
  $entries = @(1..129 | ForEach-Object { @{name="f$_.js";text=''} })
  $bytes = New-MemoryZip $entries
  Reject { Inspect $bytes } 'ARCHIVE_ENTRY_COUNT'
  $bytes = New-MemoryZip @(@{name='x';text=('a' * 1048577)})
  Reject { Inspect $bytes } 'ARCHIVE_MEMBER_SIZE'
  $entries = @(1..5 | ForEach-Object { @{name="f$_";text=('a' * 1048576)} })
  $bytes = New-MemoryZip $entries
  Reject { Inspect $bytes } 'ARCHIVE_TOTAL_SIZE'
}
Check 'malformed ZIP sanitized; real reader rejects a relative path before IO' {
  $bytes = [byte[]]::new(32)
  Reject { Inspect $bytes } 'ARCHIVE_INVALID'
  Reject { Read-P6OriginalSourceArchive 'relative.zip' } 'ARCHIVE_LOCAL_PATH'
}
Write-Output "$script:passed/8 PASS (memory-only archives; real archive NOT read)"
