$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$node = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
$cli = 'C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$project = 'demo-pal-package7-account-transactions'
$config = Join-Path $repo 'firebase.package7.emulator.json'
$testFile = Join-Path $repo 'tests\security-emulator\package7-account-transactions.emulator.test.mjs'
$classifier = Join-Path $repo 'tools\package9-account-lifecycle-phase-classifier.js'
$staticBoundary = Join-Path $repo 'tests\package9-account-lifecycle-launcher-boundary.test.mjs'
$tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-account-lifecycle-76f6551'
$tempZip = Join-Path $tempRoot 'microsoft-jdk-21.0.12.1.zip'
$ports = @(8085, 4400, 9150, 8285)
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Hash-Of([string]$path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() }
function Require-Absent([string]$path) {
  if ((Test-Path -LiteralPath $path) -or ((Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue) -ne $null)) { throw 'PATH_PRESENT' }
}
function Require-OwnedFile([string]$path, [long]$length, [string]$hash) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or $item.Length -ne $length) { throw 'FILE_PROVENANCE' }
  if ((Get-Acl -LiteralPath $path).Owner -ne $owner -or (Hash-Of $path) -ne $hash) { throw 'FILE_PROVENANCE' }
}
function Require-BoundedChildFile([string]$path, [string]$parent, [long]$maximum) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or
      $item.Directory.FullName -ne $parent -or $item.Length -gt $maximum) { throw 'BOUNDED_FILE_INVALID' }
  if ((Get-Acl -LiteralPath $path).Owner -ne $owner) { throw 'BOUNDED_FILE_INVALID' }
}
function Require-PortsClear {
  foreach ($port in $ports) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw 'PORT_BUSY' }
  }
}
function Resolve-Descendants([object[]]$rows, [int]$rootId) {
  $known = [System.Collections.Generic.HashSet[int]]::new(); [void]$known.Add($rootId)
  $result = [System.Collections.Generic.List[int]]::new(); $changed = $true
  while ($changed) {
    $changed = $false
    foreach ($row in $rows) {
      $id = [int]$row.ProcessId; $parent = [int]$row.ParentProcessId
      if ($known.Contains($parent) -and -not $known.Contains($id)) {
        [void]$known.Add($id); $result.Add($id); $changed = $true
      }
    }
  }
  @($result)
}
function Stop-ExactTree([int]$rootId) {
  $rows = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId)
  $ids = @($rootId) + @(Resolve-Descendants $rows $rootId | Sort-Object -Descending)
  foreach ($id in $ids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    if (@($ids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }).Count -eq 0) { return }
    Start-Sleep -Milliseconds 200
  } while ([DateTime]::UtcNow -lt $deadline)
  throw 'PROCESS_TREE_TERMINATION_FAILED'
}
function Quote-WindowsArgument([string]$value) {
  if ($value.Length -gt 0 -and $value -notmatch '[\s"]') { return $value }
  $builder = [System.Text.StringBuilder]::new(); [void]$builder.Append('"'); $slashes = 0
  foreach ($character in $value.ToCharArray()) {
    if ($character -eq '\') { $slashes++; continue }
    if ($character -eq '"') {
      [void]$builder.Append(('\' * (($slashes * 2) + 1))); [void]$builder.Append('"'); $slashes = 0; continue
    }
    if ($slashes) { [void]$builder.Append(('\' * $slashes)); $slashes = 0 }
    [void]$builder.Append($character)
  }
  if ($slashes) { [void]$builder.Append(('\' * ($slashes * 2))) }
  [void]$builder.Append('"'); $builder.ToString()
}
function Wait-CopyTasks([object]$stdoutCopy, [object]$stderrCopy) {
  $tasks = @($stdoutCopy, $stderrCopy | Where-Object { $_ -ne $null })
  if ($tasks.Count -eq 0) { return }
  try {
    if (-not [System.Threading.Tasks.Task]::WaitAll($tasks, 5000)) { throw 'STREAM_DRAIN_FAILED' }
  } catch { throw 'STREAM_DRAIN_FAILED' }
}
function Get-FixedReason([string]$token) {
  switch -Regex ($token) {
    '^(FILE_PROVENANCE|STATIC_BOUNDARY_FAILED|SOURCE_HASH_MISMATCH|CLI_VERSION_MISMATCH|PATH_PRESENT|WORKSPACE_ACL)$' { 'PROVENANCE'; break }
    '^PORT_BUSY$' { 'PORT_BUSY'; break }
    '^JDK_(DOWNLOAD_FAILED|ARCHIVE_STAT|ARCHIVE_SIZE|ARCHIVE_HASH|ARCHIVE_MANIFEST|EXTRACT|JAVA_STAT|JAVA_LAYOUT|JAVA_OWNER|ENV_JAVA_HOME|ENV_PATH|PRECHILD_STAT|PRECHILD_LENGTH|PRECHILD_HASH)$' { 'JDK'; break }
    '^RUN_ENV_FIXED$' { 'PROVENANCE'; break }
    '^COMMAND_PREP$' { 'PROVENANCE'; break }
    '^PROCESS_START_FAILED$' { 'PROCESS_START'; break }
    '^PROCESS_TIMEOUT$' { 'PROCESS_TIMEOUT'; break }
    '^STREAM_DRAIN_FAILED$' { 'STREAM_DRAIN'; break }
    '^(CLASSIFIER_FAILED|BOUNDED_FILE_INVALID)$' { 'CLASSIFIER'; break }
    '^ACCOUNT_MATRIX_FAILED$' { 'ACCOUNT_MATRIX'; break }
    '^TWO_TEST_SUMMARY_MISSING$' { 'TWO_TEST_SUMMARY'; break }
    '^(CLEANUP_REFUSED|TEMP_CLEANUP_FAILED|PROCESS_TREE_TERMINATION_FAILED)$' { 'CLEANUP'; break }
    default { 'UNKNOWN' }
  }
}
function Test-JdkArchiveMetadata([long]$actualSize, [string]$actualHash) {
  if ($actualSize -ne 201096952) { throw 'JDK_ARCHIVE_SIZE' }
  if ($actualHash -ne '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f') { throw 'JDK_ARCHIVE_HASH' }
}
function Get-JdkArchiveHash([string]$path, [scriptblock]$provider = { param($p) Hash-Of $p }) {
  try { & $provider $path } catch { throw 'JDK_ARCHIVE_HASH' }
}
function Get-JavaHome([object]$item) {
  try {
    $home = $item.Directory.Parent.FullName
    if ([string]::IsNullOrWhiteSpace($home)) { throw 'invalid' }
    $home
  } catch { throw 'JDK_JAVA_LAYOUT' }
}
function Get-PreChildJavaItem([string]$path, [scriptblock]$provider = { param($p) Get-Item -LiteralPath $p -Force -ErrorAction Stop }) {
  try { & $provider $path } catch { throw 'JDK_PRECHILD_STAT' }
}
function Test-PreChildJavaLength([object]$item, [long]$expected) {
  try { if ([long]$item.Length -ne $expected) { throw 'mismatch' } } catch { throw 'JDK_PRECHILD_LENGTH' }
}
function Test-PreChildJavaHash([string]$path, [string]$expected, [scriptblock]$provider = { param($p) Get-JdkArchiveHash $p }) {
  try { if ((& $provider $path) -ne $expected) { throw 'mismatch' } } catch { throw 'JDK_PRECHILD_HASH' }
}
function Get-FixedEnvironmentSetterResult([string]$name, [string]$value, [string]$token,
  [scriptblock]$provider = { param($n,$v) [Environment]::SetEnvironmentVariable($n,$v,'Process') }) {
  try { $null = & $provider $name $value; 'PASS' } catch { $token }
}
function Set-FixedEnvironmentValue([string]$name, [string]$value, [string]$token) {
  $result = Get-FixedEnvironmentSetterResult $name $value $token
  if ($result -ne 'PASS') { throw $result }
}
function Set-FixedRunEnvironment([scriptblock]$provider = {
  [Environment]::SetEnvironmentVariable('CI','1','Process')
  [Environment]::SetEnvironmentVariable('FIREBASE_CLI_DISABLE_UPDATE_CHECK','1','Process')
  [Environment]::SetEnvironmentVariable('GCLOUD_PROJECT','demo-pal-package7-account-transactions','Process')
  [Environment]::SetEnvironmentVariable('FIREBASE_CONFIG','{"projectId":"demo-pal-package7-account-transactions"}','Process')
  [Environment]::SetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','127.0.0.1:8085','Process')
}) {
  try { $null = & $provider; 'PASS' } catch { 'RUN_ENV_FIXED' }
}
function Get-ReviewedCommandArguments([scriptblock]$provider) {
  try { & $provider } catch { throw 'COMMAND_PREP' }
}
function Get-ValidatedJdkRoot([object[]]$entries) {
  $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  $roots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
  $javaMembers = 0; $rootJavaMembers = 0
  foreach ($entry in $entries) {
    $name = [string]$entry.FullName
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Contains('\') -or $name.StartsWith('/') -or
        $name.Contains(':') -or $name.Contains('//')) { throw 'JDK_ARCHIVE_MANIFEST' }
    $directory = $name.EndsWith('/')
    $trimmed = $name.TrimEnd('/')
    $parts = @($trimmed.Split('/'))
    if (($parts.Count -eq 1 -and -not $directory) -or
        @($parts | Where-Object { $_ -eq '' -or $_ -eq '.' -or $_ -eq '..' -or $_ -match '[\. ]$' -or
          ($_.Split('.')[0] -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') }).Count -gt 0) { throw 'JDK_ARCHIVE_MANIFEST' }
    if (-not $seen.Add($name)) { throw 'JDK_ARCHIVE_MANIFEST' }
    [void]$roots.Add($parts[0])
    $kind = (([int64]$entry.ExternalAttributes -shr 16) -band 0xF000)
    if (($kind -notin @(0,0x4000,0x8000)) -or ($kind -eq 0x4000 -and -not $directory) -or
        ($kind -eq 0x8000 -and $directory)) { throw 'JDK_ARCHIVE_MANIFEST' }
    if (-not $directory -and $parts.Count -ge 3 -and $parts[-2] -eq 'bin' -and $parts[-1] -eq 'java.exe') {
      $javaMembers++; if ($parts.Count -eq 3) { $rootJavaMembers++ }
    }
  }
  if ($roots.Count -ne 1 -or $javaMembers -ne 1 -or $rootJavaMembers -ne 1) { throw 'JDK_ARCHIVE_MANIFEST' }
  @($roots)[0]
}
function Read-ValidatedJdkRoot([string]$path) {
  try {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($path)
    try {
      $root = Get-ValidatedJdkRoot @($zip.Entries)
      $member = @($zip.Entries | Where-Object { $_.FullName -ceq "$root/bin/java.exe" })
      if ($member.Count -ne 1) { throw 'JDK_ARCHIVE_MANIFEST' }
      $stream = $member[0].Open()
      try {
        $hasher = [System.Security.Cryptography.SHA256]::Create()
        try { $digest = ([BitConverter]::ToString($hasher.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
        finally { $hasher.Dispose() }
      } finally { $stream.Dispose() }
      [pscustomobject]@{ Root=$root; JavaLength=[long]$member[0].Length; JavaHash=$digest }
    } finally { $zip.Dispose() }
  } catch { if ($_.Exception.Message -eq 'JDK_ARCHIVE_MANIFEST') { throw }; throw 'JDK_ARCHIVE_MANIFEST' }
}
function Test-JavaMetadata([object]$item, [string]$literalPath, [string]$actualOwner) {
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $literalPath) { throw 'JDK_JAVA_LAYOUT' }
  if ($actualOwner -ne $owner) { throw 'JDK_JAVA_OWNER' }
}
function Get-OwnerSid([string]$path) {
  try { (Get-Acl -LiteralPath $path -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
  catch { throw 'JDK_JAVA_OWNER' }
}
function Get-TrustedAclModelReason([string]$ownerSid, [object[]]$aces) {
  $trusted = @($currentSid,'S-1-5-18','S-1-5-32-544')
  if ([string]::IsNullOrWhiteSpace($ownerSid) -or $null -eq $aces) { return 'ACL_MODEL_INVALID' }
  $dangerous = [int64]([System.Security.AccessControl.FileSystemRights]::WriteData -bor
    [System.Security.AccessControl.FileSystemRights]::AppendData -bor [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::Delete -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [System.Security.AccessControl.FileSystemRights]::TakeOwnership)
  $normalized = @()
  foreach ($ace in $aces) {
    try {
      if ($null -eq $ace -or @($ace.PSObject.Properties.Name) -notcontains 'Sid' -or
        @($ace.PSObject.Properties.Name) -notcontains 'Type' -or @($ace.PSObject.Properties.Name) -notcontains 'Rights') { return 'ACL_MODEL_INVALID' }
      $sid = [string]$ace.Sid; $type = [string]$ace.Type; $rawRights = $ace.Rights
      if ([string]::IsNullOrWhiteSpace($sid) -or $type -notin @('Allow','Deny') -or $null -eq $rawRights) { return 'ACL_MODEL_INVALID' }
      if ($rawRights -isnot [byte] -and $rawRights -isnot [sbyte] -and $rawRights -isnot [int16] -and
        $rawRights -isnot [uint16] -and $rawRights -isnot [int32] -and $rawRights -isnot [uint32] -and
        $rawRights -isnot [int64] -and $rawRights -isnot [uint64] -and
        $rawRights -isnot [System.Security.AccessControl.FileSystemRights]) { return 'ACL_MODEL_INVALID' }
      $normalized += [pscustomobject]@{Sid=$sid;Type=$type;Rights=[int64]$rawRights}
    } catch { return 'ACL_MODEL_INVALID' }
  }
  foreach ($ace in $normalized) {
    if ($ace.Type -eq 'Allow' -and $ace.Sid -eq 'S-1-3-0' -and
      (([int64]$ace.Rights -band $dangerous) -ne 0) -and $ownerSid -notin $trusted) { return 'CREATOR_OWNER_UNTRUSTED' }
  }
  if ($ownerSid -notin $trusted) { return 'OWNER_UNTRUSTED' }
  foreach ($ace in $normalized) {
    if ($ace.Type -ne 'Allow' -or (([int64]$ace.Rights -band $dangerous) -eq 0)) { continue }
    if ($ace.Sid -eq 'S-1-3-0') { continue }
    if ($ace.Sid -notin $trusted) { return 'UNTRUSTED_WRITE_ACE' }
  }
  'PASS'
}
function Test-TrustedAclModel([string]$ownerSid, [object[]]$aces) {
  if ((Get-TrustedAclModelReason $ownerSid $aces) -ne 'PASS') { throw 'JDK_JAVA_OWNER' }
}
function New-AclDiagnosticToken([string]$label, [string]$reason) {
  $labels = @('WORKSPACE','JDK_ROOT','BIN','JAVA')
  $reasons = @('ACL_READ_FAILED','OWNER_UNTRUSTED','UNTRUSTED_WRITE_ACE','CREATOR_OWNER_UNTRUSTED','ACL_MODEL_INVALID')
  if ($label -notin $labels) { return 'ACL_DIAG_WORKSPACE_ACL_MODEL_INVALID' }
  if ($reason -notin $reasons) { $reason = 'ACL_MODEL_INVALID' }
  "ACL_DIAG_${label}_${reason}"
}
function Require-TrustedAcl([string]$label, [string]$path) {
  if ($label -notin @('WORKSPACE','JDK_ROOT','BIN','JAVA')) { throw (New-AclDiagnosticToken $label 'ACL_MODEL_INVALID') }
  try {
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $aces = @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
      [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();Rights=[int64]$_.FileSystemRights}
    })
  } catch { throw (New-AclDiagnosticToken $label 'ACL_READ_FAILED') }
  $reason = Get-TrustedAclModelReason $ownerSid $aces
  if ($reason -ne 'PASS') { throw (New-AclDiagnosticToken $label $reason) }
}
function Set-ExactWorkspaceAcl([string]$path) {
  try {
    $current = [System.Security.Principal.SecurityIdentifier]::new($currentSid)
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($current); $security.SetAccessRuleProtection($true,$false)
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sidText in @($currentSid,'S-1-5-18','S-1-5-32-544')) {
      $sid = [System.Security.Principal.SecurityIdentifier]::new($sidText)
      $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid,[System.Security.AccessControl.FileSystemRights]::FullControl,
        $inheritance,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow)
      [void]$security.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $security -ErrorAction Stop
  } catch { throw 'WORKSPACE_ACL' }
}
function Test-ExactWorkspaceAclModel([string]$ownerSid, [bool]$protected, [object[]]$rules) {
  $trusted = @($currentSid,'S-1-5-18','S-1-5-32-544')
  $expectedInheritance = [int]([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
  if ($ownerSid -ne $currentSid -or -not $protected -or $rules.Count -ne 3) { throw 'WORKSPACE_ACL' }
  foreach ($rule in $rules) {
    if ($rule.Sid -notin $trusted -or $rule.Type -ne 'Allow' -or $rule.Inherited -or
      [int64]$rule.Rights -ne [int64][System.Security.AccessControl.FileSystemRights]::FullControl -or
      [int]$rule.Inheritance -ne $expectedInheritance -or
      [int]$rule.Propagation -ne [int][System.Security.AccessControl.PropagationFlags]::None) { throw 'WORKSPACE_ACL' }
  }
  foreach ($sid in $trusted) { if (@($rules | Where-Object { $_.Sid -eq $sid }).Count -ne 1) { throw 'WORKSPACE_ACL' } }
}
function Require-ExactWorkspaceAcl([string]$path) {
  try {
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $rules = @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
      [pscustomobject]@{ Sid=$_.IdentityReference.Value; Type=$_.AccessControlType.ToString(); Inherited=$_.IsInherited
        Rights=[int64]$_.FileSystemRights; Inheritance=[int]$_.InheritanceFlags; Propagation=[int]$_.PropagationFlags }
    })
    Test-ExactWorkspaceAclModel $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value $acl.AreAccessRulesProtected $rules
  } catch { if ($_.Exception.Message -eq 'WORKSPACE_ACL') { throw }; throw 'WORKSPACE_ACL' }
}
function Initialize-SecureWorkspace([string]$path) {
  Require-Absent $path; New-Item -ItemType Directory -Path $path | Out-Null
  Set-ExactWorkspaceAcl $path; Require-ExactWorkspaceAcl $path; Require-TrustedAcl 'WORKSPACE' $path
}
function Get-FixedPhase([string]$record) {
  if ($record -match '^PHASE=(PASS|SOURCE_LOAD_WARNING|MALFORMED_EVIDENCE|MATRIX_INCOMPLETE|TAP_SUMMARY_MISSING|CHILD_NONZERO);COMPLETE=[01];VALID=[01]$') { return $Matches[1] }
  'PHASE_UNDETERMINED'
}
function Invoke-Bounded([string]$file, [string[]]$arguments, [string]$workingDirectory,
  [string]$stdout, [string]$stderr, [int]$timeoutMs) {
  Require-Absent $stdout; Require-Absent $stderr
  $outStream = [System.IO.File]::Open($stdout, 'CreateNew', 'Write')
  $errStream = [System.IO.File]::Open($stderr, 'CreateNew', 'Write')
  $process = $null; $outCopy = $null; $errCopy = $null; $started = $false; $completed = $false; $drained = $false
  try {
    $info = [System.Diagnostics.ProcessStartInfo]::new($file)
    $info.WorkingDirectory = $workingDirectory; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $info.Arguments = (($arguments | ForEach-Object { Quote-WindowsArgument $_ }) -join ' ')
    $process = [System.Diagnostics.Process]::new(); $process.StartInfo = $info
    if (-not $process.Start()) { throw 'PROCESS_START_FAILED' }
    $started = $true; $null = $process.Handle
    $outCopy = $process.StandardOutput.BaseStream.CopyToAsync($outStream)
    $errCopy = $process.StandardError.BaseStream.CopyToAsync($errStream)
    if (-not $process.WaitForExit($timeoutMs)) {
      Stop-ExactTree $process.Id
      Wait-CopyTasks $outCopy $errCopy; $drained = $true
      throw 'PROCESS_TIMEOUT'
    }
    $process.WaitForExit(); $process.Refresh(); $code = [int]$process.ExitCode
    Wait-CopyTasks $outCopy $errCopy; $drained = $true
    $completed = $true
    [pscustomobject]@{ ExitCode = $code }
  } finally {
    if ($started -and -not $completed -and $process) {
      if (Get-Process -Id $process.Id -ErrorAction SilentlyContinue) { Stop-ExactTree $process.Id }
      if (-not $drained) { Wait-CopyTasks $outCopy $errCopy; $drained = $true }
    }
    if ($outStream) { $outStream.Dispose() }; if ($errStream) { $errStream.Dispose() }; if ($process) { $process.Dispose() }
  }
}
function Test-SafeRootShape([object]$item, [string]$literal, [string]$expectedParent, [string]$expectedOwner) {
  $item.PSIsContainer -and $item.LinkType -eq $null -and $item.FullName -eq $literal -and
    $item.Parent.FullName -eq $expectedParent -and $item.Owner -eq $expectedOwner
}
function Remove-ValidatedRoot([string]$path, [string]$expectedParent) {
  $root = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  $shape = [pscustomobject]@{ PSIsContainer=$root.PSIsContainer; LinkType=$root.LinkType; FullName=$root.FullName;
    Parent=$root.Parent; Owner=(Get-Acl -LiteralPath $path).Owner }
  if (-not (Test-SafeRootShape $shape $path $expectedParent $owner)) { throw 'CLEANUP_REFUSED' }
  Remove-Item -LiteralPath $path -Recurse -Force
  Require-Absent $path
}
function Remove-ExactArtifacts {
  $expectedParent = 'C:\Users\JVPAN\AppData\Local\Temp'
  if (Test-Path -LiteralPath $tempZip) {
    $zip = Get-Item -LiteralPath $tempZip -Force
    if ($zip.PSIsContainer -or $zip.LinkType -ne $null -or $zip.FullName -ne $tempZip -or
        $zip.Directory.FullName -ne $tempRoot -or (Get-Acl -LiteralPath $tempZip).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin @($currentSid,'S-1-5-18','S-1-5-32-544')) { throw 'CLEANUP_REFUSED' }
    Remove-Item -LiteralPath $tempZip -Force
  }
  if (Test-Path -LiteralPath $tempRoot) {
    foreach ($name in @('firebase-debug.log','firestore-debug.log','firebase-stdout.log',
      'firebase-stderr.log','classifier.log','classifier-error.log')) {
      $candidate = Join-Path $tempRoot $name
      if (Test-Path -LiteralPath $candidate) { Require-BoundedChildFile $candidate $tempRoot 2097152 }
    }
    Remove-ValidatedRoot $tempRoot $expectedParent
  }
  Require-Absent $tempZip; Require-Absent $tempRoot
  foreach ($path in @('firebase-debug.log','firestore-debug.log','firebase-stdout.log',
    'firebase-stderr.log','classifier.log','classifier-error.log')) { Require-Absent (Join-Path $tempRoot $path) }
}

$stdout = Join-Path $tempRoot 'firebase-stdout.log'; $stderr = Join-Path $tempRoot 'firebase-stderr.log'
$classOut = Join-Path $tempRoot 'classifier.log'; $classErr = Join-Path $tempRoot 'classifier-error.log'
$runCode = 1; $lastStage = 'PROVENANCE'; $fixedReason = 'UNKNOWN'; $accountPhase = 'PHASE_UNDETERMINED'
$emulatorExit = $null; $cleanupPassed = $false; $aclObject = $null; $aclReason = $null
try {
  Set-Location -LiteralPath $repo
  Require-OwnedFile $node 92825416 '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237'
  Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
  $lastStage = 'STATIC'
  Require-OwnedFile $staticBoundary 4852 'b6c5062171762e1497a2d37098de84d675fc75530ad6e63e8f11255ff4f8bf1d'
  & $node --test $staticBoundary
  if ($LASTEXITCODE -ne 0) { throw 'STATIC_BOUNDARY_FAILED' }
  if ((& $node --version 2>$null).Trim() -ne 'v24.19.0') { throw 'FILE_PROVENANCE' }
  $lastStage = 'SOURCE_HASHES'
  $expected = @{
    'firebase.package7.emulator.json'='65600470c547203e938506d95cdbe0064723f91e0251815808843a2066d001ed'
    'tests/security-emulator/package7-account-transactions.emulator.test.mjs'='d41f28cf299242d4e6d606bf992a57e97d4b7c964fb90158d81833944adab605'
    'tests/package9-account-admin-emulator-boundary.test.mjs'='781b65542280da1f1c9f6f9a774dab622e41f9398835264493ce49707b348e10'
    'functions-account-admin/account-admin-transaction-adapter.js'='8cbe0eda82cbbeb3ba7d12f25f208e0c20b81aadca196632c706398269ea1c6d'
    'functions-account-admin/account-admin-workflow.js'='ce2d7dadc24a93987c857192bcb0aa3aff518f240f2ac960e66d622095d78901'
    'functions-account-admin/account-access-policy.js'='60f24b245f9bb39a537eca253f6396345d1bba6ff271a9731c067bbc8f654e1f'
    'functions-account-admin/privileged-role-lifecycle-policy.js'='007b581d549a8aee56364d4b66475b492636d2e006dec7767527427016af9631'
    'functions/privileged-role-lifecycle-policy.js'='007b581d549a8aee56364d4b66475b492636d2e006dec7767527427016af9631'
    'tools/package9-account-lifecycle-phase-classifier.js'='4186a636e574500161e0cf67644adb476530e9343a8932fcb9482d8158eaa549'
    'tests/package9-account-lifecycle-classifier.test.cjs'='36a33d856da763e39213a848fabb9bdd0ca657060825c04b287b362676e4ec84'
  }
  foreach ($entry in $expected.GetEnumerator()) { if ((Hash-Of (Join-Path $repo $entry.Key)) -ne $entry.Value) { throw 'SOURCE_HASH_MISMATCH' } }
  $lastStage = 'CLI_VERSION'
  if ((& $cli --version 2>$null).Trim() -ne '14.11.0') { throw 'CLI_VERSION_MISMATCH' }
  $lastStage = 'TEMP_PREFLIGHT'
  Require-Absent $tempRoot; Require-PortsClear
  Initialize-SecureWorkspace $tempRoot
  $lastStage = 'JDK_DOWNLOAD'
  try { $null = Invoke-WebRequest -Uri 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' -OutFile $tempZip }
  catch { throw 'JDK_DOWNLOAD_FAILED' }
  $lastStage = 'JDK_ARCHIVE_STAT'
  try { $zipItem = Get-Item -LiteralPath $tempZip -Force -ErrorAction Stop } catch { throw 'JDK_ARCHIVE_STAT' }
  $lastStage = 'JDK_ARCHIVE_SIZE'; if ($zipItem.Length -ne 201096952) { throw 'JDK_ARCHIVE_SIZE' }
  $lastStage = 'JDK_ARCHIVE_HASH'; if ((Get-JdkArchiveHash $tempZip) -ne '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f') { throw 'JDK_ARCHIVE_HASH' }
  $lastStage = 'JDK_ARCHIVE_MANIFEST'; $jdkEvidence = Read-ValidatedJdkRoot $tempZip; $jdkRoot = $jdkEvidence.Root
  $lastStage = 'JDK_EXTRACT'; try { Expand-Archive -LiteralPath $tempZip -DestinationPath $tempRoot } catch { throw 'JDK_EXTRACT' }
  $java = Join-Path $tempRoot (Join-Path $jdkRoot 'bin\java.exe')
  $lastStage = 'JDK_JAVA_STAT'; try { $javaItem = Get-Item -LiteralPath $java -Force -ErrorAction Stop } catch { throw 'JDK_JAVA_STAT' }
  $lastStage = 'JDK_JAVA_LAYOUT'; if ($javaItem.PSIsContainer -or $javaItem.LinkType -ne $null -or $javaItem.FullName -ne $java) { throw 'JDK_JAVA_LAYOUT' }
  if ($javaItem.Length -ne $jdkEvidence.JavaLength -or (Get-JdkArchiveHash $java) -ne $jdkEvidence.JavaHash) { throw 'JDK_JAVA_LAYOUT' }
  $rootPath = Join-Path $tempRoot $jdkRoot; $binPath = Join-Path $rootPath 'bin'
  foreach ($directoryPath in @($rootPath,$binPath)) {
    $directoryItem = Get-Item -LiteralPath $directoryPath -Force -ErrorAction Stop
    if (-not $directoryItem.PSIsContainer -or $directoryItem.LinkType -ne $null -or $directoryItem.FullName -ne $directoryPath) { throw 'JDK_JAVA_LAYOUT' }
  }
  if ($javaItem.Directory.FullName -ne $binPath) { throw 'JDK_JAVA_LAYOUT' }
  $lastStage = 'JDK_JAVA_OWNER'
  Require-TrustedAcl 'WORKSPACE' $tempRoot
  Require-TrustedAcl 'JDK_ROOT' $rootPath
  Require-TrustedAcl 'BIN' $binPath
  Require-TrustedAcl 'JAVA' $java
  $lastStage = 'JDK_ACL_COMPLETE'
  $javaHome = $rootPath
  $lastStage = 'JDK_ENV_JAVA_HOME'; Set-FixedEnvironmentValue 'JAVA_HOME' $javaHome 'JDK_ENV_JAVA_HOME'
  $lastStage = 'JDK_ENV_PATH'; Set-FixedEnvironmentValue 'PATH' $binPath 'JDK_ENV_PATH'
  $lastStage = 'RUN_ENV_FIXED'; if ((Set-FixedRunEnvironment) -ne 'PASS') { throw 'RUN_ENV_FIXED' }
  $lastStage = 'COMMAND_PREP'
  $prepared = Get-ReviewedCommandArguments {
    $command = "`"$node`" --test --test-reporter=tap --test-concurrency=1 `"$testFile`""
    [pscustomobject]@{ Arguments=@('emulators:exec','--project',$project,'--config',$config,'--only','firestore',$command) }
  }
  $arguments = @($prepared.Arguments)
  $lastStage = 'JDK_PRECHILD_STAT'; $preChildJava = Get-PreChildJavaItem $java
  $lastStage = 'JDK_PRECHILD_LENGTH'; Test-PreChildJavaLength $preChildJava $jdkEvidence.JavaLength
  $lastStage = 'JDK_PRECHILD_HASH'; Test-PreChildJavaHash $java $jdkEvidence.JavaHash
  $lastStage = 'EMULATOR_PROCESS'
  $result = Invoke-Bounded $cli $arguments $tempRoot $stdout $stderr 180000
  $emulatorExit = [int]$result.ExitCode
  Require-BoundedChildFile $stdout $tempRoot 2097152; Require-BoundedChildFile $stderr $tempRoot 2097152
  $lastStage = 'CLASSIFIER_PROCESS'
  $classResult = Invoke-Bounded $node @($classifier,[string]$result.ExitCode,$stdout,$stderr) $tempRoot $classOut $classErr 10000
  Require-BoundedChildFile $classOut $tempRoot 256; Require-BoundedChildFile $classErr $tempRoot 256
  if ($classResult.ExitCode -ne 0 -or (Get-Item $classErr).Length -ne 0) { throw 'CLASSIFIER_FAILED' }
  $record = (Get-Content -LiteralPath $classOut -Raw).Trim()
  $accountPhase = Get-FixedPhase $record
  $lastStage = 'ACCOUNT_EVIDENCE'
  if ($record -ne 'PHASE=PASS;COMPLETE=1;VALID=1' -or $result.ExitCode -ne 0) { throw 'ACCOUNT_MATRIX_FAILED' }
  $combined = (Get-Content -LiteralPath $stdout -Raw) + "`n" + (Get-Content -LiteralPath $stderr -Raw)
  if ($combined -notmatch '# tests 2' -or $combined -notmatch '# pass 2' -or $combined -notmatch '# fail 0') { throw 'TWO_TEST_SUMMARY_MISSING' }
  Write-Output 'PACKAGE9_ACCOUNT_LIFECYCLE_EMULATOR_PASS'; $runCode = 0
} catch {
  $token = $_.Exception.Message
  if ($token -match '^ACL_DIAG_(WORKSPACE|JDK_ROOT|BIN|JAVA)_(ACL_READ_FAILED|OWNER_UNTRUSTED|UNTRUSTED_WRITE_ACE|CREATOR_OWNER_UNTRUSTED|ACL_MODEL_INVALID)$') {
    $aclObject=$Matches[1]; $aclReason=$Matches[2]; $fixedReason='JDK'
  } else { $fixedReason = Get-FixedReason $token }
  $runCode = 1
} finally {
  $lastStageBeforeCleanup = $lastStage; $lastStage = 'CLEANUP'
  try { Remove-ExactArtifacts; Require-PortsClear; $cleanupPassed = $true } catch { $fixedReason = 'CLEANUP'; $runCode = 1 }
}
if ($runCode -ne 0) {
  Write-Output "DIAG_RUNNER_STAGE=$lastStageBeforeCleanup"
  Write-Output "DIAG_RUNNER_REASON=$fixedReason"
  Write-Output "DIAG_ACCOUNT_PHASE=$accountPhase"
  if ($null -ne $aclObject -and $null -ne $aclReason) { Write-Output "DIAG_ACL_OBJECT=$aclObject"; Write-Output "DIAG_ACL_REASON=$aclReason" }
  if ($emulatorExit -is [int]) { Write-Output "DIAG_CHILD_EXIT=$emulatorExit" }
  Write-Output 'PACKAGE9_ACCOUNT_LIFECYCLE_EMULATOR_FAIL'
}
if ($cleanupPassed) { Write-Output 'PACKAGE9_ACCOUNT_LIFECYCLE_CLEANUP_PASS' } else { Write-Output 'PACKAGE9_ACCOUNT_LIFECYCLE_CLEANUP_FAIL' }
exit $runCode
