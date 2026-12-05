param([switch]$ProcessTreeAlgorithmSelfTest, [switch]$CleanupValidationSelfTest,
  [switch]$RunnerInvocationSelfTest, [switch]$DiagnosticsSelfTest, [switch]$JdkVerificationSelfTest,
  [switch]$OwnershipProbeSelfTest, [switch]$SecuredWorkspaceSelfTest)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$node = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
$cli = 'C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$project = 'demo-pal-package9-public-bearer'
$config = Join-Path $repo 'firebase.package9.public-bearer-emulator.json'
$testFile = Join-Path $repo 'tests\security-emulator\package9-public-bearer.emulator.test.mjs'
$classifier = Join-Path $repo 'tools\package9-public-bearer-phase-classifier.js'
$staticBoundary = Join-Path $repo 'tests\package9-public-bearer-emulator-preparation-boundary.test.mjs'
$runnerFixture = Join-Path $repo 'tests\package8-rules-runner-fixture.mjs'
$tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-public-bearer-final'
$tempZip = Join-Path $tempRoot 'microsoft-jdk-21.0.12.1.zip'
$ports = @(8101, 4421, 9150, 8285)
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
    '^PUBLIC_BEARER_MATRIX_FAILED$' { 'PUBLIC_BEARER_MATRIX'; break }
    '^SEVEN_TEST_SUMMARY_MISSING$' { 'SEVEN_TEST_SUMMARY'; break }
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
  [Environment]::SetEnvironmentVariable('GCLOUD_PROJECT','demo-pal-package9-public-bearer','Process')
  [Environment]::SetEnvironmentVariable('FIREBASE_CONFIG','{"projectId":"demo-pal-package9-public-bearer"}','Process')
  [Environment]::SetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','127.0.0.1:8101','Process')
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
function Invoke-OwnedWorkspaceCleanup([bool]$created, [scriptblock]$cleanup) {
  if (-not $created) { return 'PRESERVED' }
  & $cleanup
  'CLEANED'
}
function Get-FixedPhase([string]$record) {
  if ($record -match '^PHASE=(PASS|ACTIVE_STATE_FAILED|TICKET_ALLOWED_FAILED|TICKET_DENIED_FAILED|SAFETY_ALLOWED_FAILED|SAFETY_DENIED_FAILED|DAILY_TRANSACTION_FAILED|MANIFEST_FAILED|MATRIX_INCOMPLETE|TAP_SUMMARY_MISSING|MALFORMED_EVIDENCE);COMPLETE=[01];VALID=[01]$') { return $Matches[1] }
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
    foreach ($name in @('firebase-debug.log','firestore-debug.log','storage-debug.log','firebase-stdout.log',
      'firebase-stderr.log','classifier.log','classifier-error.log')) {
      $candidate = Join-Path $tempRoot $name
      if (Test-Path -LiteralPath $candidate) { Require-BoundedChildFile $candidate $tempRoot 2097152 }
    }
    Remove-ValidatedRoot $tempRoot $expectedParent
  }
  Require-Absent $tempZip; Require-Absent $tempRoot
  foreach ($path in @('firebase-debug.log','firestore-debug.log','storage-debug.log','firebase-stdout.log',
    'firebase-stderr.log','classifier.log','classifier-error.log')) { Require-Absent (Join-Path $tempRoot $path) }
}

if ($ProcessTreeAlgorithmSelfTest) {
  $rows = @([pscustomobject]@{ProcessId=11;ParentProcessId=10},[pscustomobject]@{ProcessId=12;ParentProcessId=11},
    [pscustomobject]@{ProcessId=99;ParentProcessId=1})
  if (@(Resolve-Descendants $rows 10) -join ',' -ne '11,12') { throw 'PROCESS_TREE_SELF_TEST_FAILED' }
  Write-Output 'PROCESS_TREE_SELF_TEST_PASS'; exit 0
}
if ($CleanupValidationSelfTest) {
  $good = [pscustomobject]@{PSIsContainer=$true;LinkType=$null;FullName=$tempRoot;
    Parent=[pscustomobject]@{FullName='C:\Users\JVPAN\AppData\Local\Temp'};Owner=$owner}
  if (-not (Test-SafeRootShape $good $tempRoot 'C:\Users\JVPAN\AppData\Local\Temp' $owner)) { throw 'CLEANUP_SELF_TEST_FAILED' }
  foreach ($bad in @(
    [pscustomobject]@{PSIsContainer=$true;LinkType='SymbolicLink';FullName=$tempRoot;Parent=$good.Parent;Owner=$owner},
    [pscustomobject]@{PSIsContainer=$true;LinkType=$null;FullName=$tempRoot;Parent=[pscustomobject]@{FullName='C:\wrong'};Owner=$owner},
    [pscustomobject]@{PSIsContainer=$true;LinkType=$null;FullName=$tempRoot;Parent=$good.Parent;Owner='WRONG\OWNER'})) {
    if (Test-SafeRootShape $bad $tempRoot 'C:\Users\JVPAN\AppData\Local\Temp' $owner) { throw 'CLEANUP_SELF_TEST_FAILED' }
  }
  $ownershipRoot='C:\Users\JVPAN\AppData\Local\Temp\pal-package9-public-bearer-cleanup-ownership-selftest'
  Require-Absent $ownershipRoot
  try {
    New-Item -ItemType Directory -Path $ownershipRoot | Out-Null
    $sentinel=Join-Path $ownershipRoot 'sentinel.txt'
    $stream=[System.IO.File]::Open($sentinel,'CreateNew','Write');$stream.Dispose()
    if ((Invoke-OwnedWorkspaceCleanup $false { Remove-ValidatedRoot $ownershipRoot 'C:\Users\JVPAN\AppData\Local\Temp' }) -ne 'PRESERVED' -or
        -not (Test-Path -LiteralPath $sentinel)) { throw 'CLEANUP_OWNERSHIP_SELF_TEST_FAILED' }
    Remove-ValidatedRoot $ownershipRoot 'C:\Users\JVPAN\AppData\Local\Temp'
    New-Item -ItemType Directory -Path $ownershipRoot | Out-Null
    if ((Invoke-OwnedWorkspaceCleanup $true { Remove-ValidatedRoot $ownershipRoot 'C:\Users\JVPAN\AppData\Local\Temp' }) -ne 'CLEANED') {
      throw 'CLEANUP_OWNERSHIP_SELF_TEST_FAILED'
    }
    Require-Absent $ownershipRoot
  } finally { if (Test-Path -LiteralPath $ownershipRoot) { Remove-ValidatedRoot $ownershipRoot 'C:\Users\JVPAN\AppData\Local\Temp' } }
  Write-Output 'CLEANUP_OWNERSHIP_SELF_TEST_PASS'
  Write-Output 'CLEANUP_VALIDATION_SELF_TEST_PASS'; exit 0
}
if ($RunnerInvocationSelfTest) {
  Require-OwnedFile $node 92825416 '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237'
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-public-bearer-runner-selftest'
  $selfOut = Join-Path $selfRoot 'stdout.log'; $selfErr = Join-Path $selfRoot 'stderr.log'
  $timeoutOut = Join-Path $selfRoot 'timeout-stdout.log'; $timeoutErr = Join-Path $selfRoot 'timeout-stderr.log'
  $repoDebug = Join-Path $repo 'firebase-debug.log'
  Require-Absent $selfRoot; Require-Absent $repoDebug
  try {
    New-Item -ItemType Directory -Path $selfRoot | Out-Null
    $result = Invoke-Bounded $node @($runnerFixture,$selfRoot) $selfRoot $selfOut $selfErr 10000
    Require-BoundedChildFile $selfOut $selfRoot 256; Require-BoundedChildFile $selfErr $selfRoot 256
    if ($result.ExitCode -ne 0 -or (Get-Content -LiteralPath $selfOut -Raw).Trim() -ne 'RULES_RUNNER_WORKDIR_PASS' -or
        (Get-Item -LiteralPath $selfErr).Length -ne 0) { throw 'RUNNER_INVOCATION_SELF_TEST_FAILED' }
    Require-BoundedChildFile (Join-Path $selfRoot 'firebase-debug.log') $selfRoot 256
    Require-Absent $repoDebug
    try {
      $null = Invoke-Bounded $node @($runnerFixture,$selfRoot,'timeout') $selfRoot $timeoutOut $timeoutErr 300
      throw 'RUNNER_TIMEOUT_SELF_TEST_FAILED'
    } catch {
      if ($_.Exception.Message -ne 'PROCESS_TIMEOUT') { throw }
    }
    Require-BoundedChildFile $timeoutOut $selfRoot 256; Require-BoundedChildFile $timeoutErr $selfRoot 256
    if ((Get-Content -LiteralPath $timeoutOut -Raw).Trim() -ne 'TIMEOUT_STDOUT' -or
        (Get-Content -LiteralPath $timeoutErr -Raw).Trim() -ne 'TIMEOUT_STDERR') { throw 'RUNNER_TIMEOUT_SELF_TEST_FAILED' }
  } finally {
    if (Test-Path -LiteralPath $selfRoot) { Remove-ValidatedRoot $selfRoot 'C:\Users\JVPAN\AppData\Local\Temp' }
  }
  Require-Absent $selfRoot; Require-Absent $repoDebug
  Write-Output 'RUNNER_INVOCATION_SELF_TEST_PASS'; exit 0
}
if ($DiagnosticsSelfTest) {
  $cases = @{ 'PORT_BUSY'='PORT_BUSY';'JDK_ARCHIVE_HASH'='JDK';'PROCESS_START_FAILED'='PROCESS_START';
    'PROCESS_TIMEOUT'='PROCESS_TIMEOUT';'STREAM_DRAIN_FAILED'='STREAM_DRAIN';'CLASSIFIER_FAILED'='CLASSIFIER';
    'PUBLIC_BEARER_MATRIX_FAILED'='PUBLIC_BEARER_MATRIX';'SEVEN_TEST_SUMMARY_MISSING'='SEVEN_TEST_SUMMARY';'CLEANUP_REFUSED'='CLEANUP';
    'token=user@example.invalid secret=abc'='UNKNOWN' }
  foreach ($entry in $cases.GetEnumerator()) { if ((Get-FixedReason $entry.Key) -ne $entry.Value) { throw 'DIAGNOSTICS_SELF_TEST_FAILED' } }
  if ((Get-FixedPhase 'PHASE=MANIFEST_FAILED;COMPLETE=0;VALID=1') -ne 'MANIFEST_FAILED' -or
      (Get-FixedPhase 'email=user@example.invalid') -ne 'PHASE_UNDETERMINED') { throw 'DIAGNOSTICS_SELF_TEST_FAILED' }
  Write-Output 'DIAGNOSTICS_SELF_TEST_PASS'; exit 0
}
if ($JdkVerificationSelfTest) {
  foreach ($case in @(
    @{ Run={ Test-JdkArchiveMetadata 1 'bad' }; Token='JDK_ARCHIVE_SIZE' },
    @{ Run={ Test-JdkArchiveMetadata 201096952 'bad' }; Token='JDK_ARCHIVE_HASH' },
    @{ Run={ Test-JavaMetadata ([pscustomobject]@{PSIsContainer=$true;LinkType=$null;FullName='x'}) 'x' $owner }; Token='JDK_JAVA_LAYOUT' },
    @{ Run={ Test-JavaMetadata ([pscustomobject]@{PSIsContainer=$false;LinkType='SymbolicLink';FullName='x'}) 'x' $owner }; Token='JDK_JAVA_LAYOUT' },
    @{ Run={ Test-JavaMetadata ([pscustomobject]@{PSIsContainer=$false;LinkType=$null;FullName='x'}) 'x' 'sensitive@example.invalid' }; Token='JDK_JAVA_OWNER' })) {
    try { & $case.Run; throw 'JDK_SELF_TEST_MISSED' } catch { if ($_.Exception.Message -ne $case.Token) { throw 'JDK_SELF_TEST_FAILED' } }
  }
  Test-JdkArchiveMetadata 201096952 '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f'
  Test-JavaMetadata ([pscustomobject]@{PSIsContainer=$false;LinkType=$null;FullName='x'}) 'x' $owner
  try { $null = Get-JdkArchiveHash 'x' { throw 'token=secret' }; throw 'JDK_SELF_TEST_MISSED' }
  catch { if ($_.Exception.Message -ne 'JDK_ARCHIVE_HASH') { throw 'JDK_SELF_TEST_FAILED' } }
  try { $null = Get-JavaHome ([pscustomobject]@{Directory=$null}); throw 'JDK_SELF_TEST_MISSED' }
  catch { if ($_.Exception.Message -ne 'JDK_JAVA_LAYOUT') { throw 'JDK_SELF_TEST_FAILED' } }
  foreach ($case in @(
    @{Run={Get-PreChildJavaItem 'x' {throw 'sensitive path'}};Token='JDK_PRECHILD_STAT'},
    @{Run={Test-PreChildJavaLength ([pscustomobject]@{Length=2}) 1};Token='JDK_PRECHILD_LENGTH'},
    @{Run={Test-PreChildJavaLength ([pscustomobject]@{}) 1};Token='JDK_PRECHILD_LENGTH'},
    @{Run={Test-PreChildJavaHash 'x' 'expected' {param($p) 'different'}};Token='JDK_PRECHILD_HASH'},
    @{Run={Test-PreChildJavaHash 'x' 'expected' {throw 'sensitive hash'}};Token='JDK_PRECHILD_HASH'})) {
    try { & $case.Run; throw 'JDK_SELF_TEST_MISSED' } catch { if ($_.Exception.Message -ne $case.Token) { throw 'JDK_SELF_TEST_FAILED' } }
  }
  $failEnvironment = { param($name,$value) throw 'sensitive environment' }
  if ((Get-FixedEnvironmentSetterResult 'JAVA_HOME' 'root' 'JDK_ENV_JAVA_HOME' $failEnvironment) -ne 'JDK_ENV_JAVA_HOME' -or
      (Get-FixedEnvironmentSetterResult 'PATH' 'bin' 'JDK_ENV_PATH' $failEnvironment) -ne 'JDK_ENV_PATH' -or
      (Set-FixedRunEnvironment {throw 'sensitive run environment'}) -ne 'RUN_ENV_FIXED') { throw 'JDK_SELF_TEST_FAILED' }
  try { $null=Get-ReviewedCommandArguments {throw 'sensitive command'}; throw 'JDK_SELF_TEST_MISSED' }
  catch { if ($_.Exception.Message -ne 'COMMAND_PREP') { throw 'JDK_SELF_TEST_FAILED' } }
  $envNames=@('JAVA_HOME','PATH','CI','FIREBASE_CLI_DISABLE_UPDATE_CHECK','GCLOUD_PROJECT','FIREBASE_CONFIG','FIRESTORE_EMULATOR_HOST');$saved=@{}
  foreach($name in $envNames){$saved[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
  try {
    Set-FixedEnvironmentValue 'JAVA_HOME' 'root' 'JDK_ENV_JAVA_HOME'
    Set-FixedEnvironmentValue 'PATH' 'bin' 'JDK_ENV_PATH'
    if ((Set-FixedRunEnvironment) -ne 'PASS' -or $env:JAVA_HOME -ne 'root' -or $env:PATH -ne 'bin' -or
      $env:CI -ne '1' -or $env:FIREBASE_CLI_DISABLE_UPDATE_CHECK -ne '1' -or
      $env:GCLOUD_PROJECT -ne 'demo-pal-package9-public-bearer' -or
      $env:FIREBASE_CONFIG -ne '{"projectId":"demo-pal-package9-public-bearer"}' -or
      $env:FIRESTORE_EMULATOR_HOST -ne '127.0.0.1:8101') { throw 'JDK_SELF_TEST_FAILED' }
    Write-Output 'ENVIRONMENT_DEFAULT_PROVIDER_PASS=True'
  } finally { foreach($name in $envNames){[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')} }
  Test-PreChildJavaLength ([pscustomobject]@{Length=1}) 1
  Test-PreChildJavaHash 'x' 'expected' {param($p) 'expected'}
  foreach ($token in @('JDK_ENV_JAVA_HOME','JDK_ENV_PATH','JDK_PRECHILD_STAT','JDK_PRECHILD_LENGTH','JDK_PRECHILD_HASH')) {
    if ((Get-FixedReason $token) -ne 'JDK') { throw 'JDK_SELF_TEST_FAILED' }
  }
  if ((Get-FixedReason 'RUN_ENV_FIXED') -ne 'PROVENANCE' -or (Get-FixedReason 'COMMAND_PREP') -ne 'PROVENANCE') { throw 'JDK_SELF_TEST_FAILED' }
  if ((Get-FixedReason 'JDK_DOWNLOAD_FAILED') -ne 'JDK') { throw 'JDK_SELF_TEST_FAILED' }
  $write = [int64][System.Security.AccessControl.FileSystemRights]::WriteData
  $read = [int64][System.Security.AccessControl.FileSystemRights]::ReadAndExecute
  foreach ($trustedOwner in @($currentSid,'S-1-5-18','S-1-5-32-544')) {
    Test-TrustedAclModel $trustedOwner @([pscustomobject]@{Sid=$trustedOwner;Type='Allow';Rights=$write})
    Test-TrustedAclModel $trustedOwner @([pscustomobject]@{Sid='S-1-1-0';Type='Allow';Rights=$read})
    Test-TrustedAclModel $trustedOwner @([pscustomobject]@{Sid='S-1-3-0';Type='Allow';Rights=$write})
  }
  foreach ($model in @(
    @{Owner='S-1-5-21-999';Aces=@()},
    @{Owner=$currentSid;Aces=@([pscustomobject]@{Sid='S-1-1-0';Type='Allow';Rights=$write})},
    @{Owner=$currentSid;Aces=@([pscustomobject]@{Sid='S-1-5-11';Type='Allow';Rights=$write})})) {
    try { Test-TrustedAclModel $model.Owner $model.Aces; throw 'JDK_SELF_TEST_MISSED' }
    catch { if ($_.Exception.Message -ne 'JDK_JAVA_OWNER') { throw 'JDK_SELF_TEST_FAILED' } }
  }
  $e = { param($n,$a=0) [pscustomobject]@{FullName=$n;ExternalAttributes=$a} }
  if ((Get-ValidatedJdkRoot @((& $e 'root/' 0x40000000); (& $e 'root/bin/' 0x40000000); (& $e 'root/bin/java.exe' 0x80000000))) -ne 'root') { throw 'JDK_SELF_TEST_FAILED' }
  foreach ($bad in @(
    @((& $e 'a/bin/java.exe'); (& $e 'b/file')), @(& $e '../x/bin/java.exe'), @(& $e 'C:/x/bin/java.exe'),
    @(& $e 'x\bin\java.exe'), @((& $e 'r/bin/java.exe'); (& $e 'R/BIN/JAVA.EXE')),
    @(& $e 'r/bin/java.exe' 0xA0000000), @(& $e 'r/bin/tool.exe'),
    @((& $e 'r/bin/java.exe'); (& $e 'r/other/bin/java.exe')),
    @((& $e 'root'); (& $e 'root/bin/java.exe')), @((& $e 'a/' 0x40000000); (& $e 'b/bin/java.exe')),
    @((& $e 'a/' 0x40000000); (& $e 'b/bin/java.exe')), @(& $e 'r/CON.txt'),
    @(& $e 'r/bad./bin/java.exe'), @(& $e 'r/na:me/bin/java.exe'))) {
    try { $null = Get-ValidatedJdkRoot $bad; throw 'JDK_SELF_TEST_MISSED' } catch { if ($_.Exception.Message -ne 'JDK_ARCHIVE_MANIFEST') { throw 'JDK_SELF_TEST_FAILED' } }
  }
  if ((Get-FixedReason 'arbitrary token=secret') -ne 'UNKNOWN') { throw 'JDK_SELF_TEST_FAILED' }
  Write-Output 'JDK_VERIFICATION_SELF_TEST_PASS'; exit 0
}
if ($OwnershipProbeSelfTest) {
  $probeRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-owner-probe'
  Require-Absent $probeRoot
  try {
    New-Item -ItemType Directory -Path $probeRoot | Out-Null
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($variant in @('DOS','UNIX')) {
      $probeZip = Join-Path $probeRoot "$variant.zip"; $expanded = Join-Path $probeRoot "expanded-$variant"
      $archive = [System.IO.Compression.ZipFile]::Open($probeZip,[System.IO.Compression.ZipArchiveMode]::Create)
      try {
        foreach ($name in @('root/','root/bin/','root/bin/java.exe')) {
          $entry = $archive.CreateEntry($name)
          if ($variant -eq 'UNIX') { $entry.ExternalAttributes = if ($name.EndsWith('/')) { 0x41ED0000 } else { 0x81A40000 } }
          if (-not $name.EndsWith('/')) { $writer=[IO.StreamWriter]::new($entry.Open());try{$writer.Write('PAL-P8-OWNER-PROBE')}finally{$writer.Dispose()} }
        }
      } finally { $archive.Dispose() }
      Expand-Archive -LiteralPath $probeZip -DestinationPath $expanded
      $rootPath=Join-Path $expanded 'root';$binPath=Join-Path $rootPath 'bin';$filePath=Join-Path $binPath 'java.exe'
      $rootSid=Get-OwnerSid $rootPath;$binSid=Get-OwnerSid $binPath;$fileSid=Get-OwnerSid $filePath
      Write-Output "OWNER_PROBE_${variant}_ROOT_CURRENT=$($rootSid -eq $currentSid)"
      Write-Output "OWNER_PROBE_${variant}_BIN_ROOT=$($binSid -eq $rootSid)"
      Write-Output "OWNER_PROBE_${variant}_FILE_ROOT=$($fileSid -eq $rootSid)"
    }
  } finally {
    if (Test-Path -LiteralPath $probeRoot) { Remove-ValidatedRoot $probeRoot 'C:\Users\JVPAN\AppData\Local\Temp' }
  }
  Require-Absent $probeRoot
  Write-Output 'OWNER_PROBE_CLEANUP_PASS'; exit 0
}
if ($SecuredWorkspaceSelfTest) {
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-secure-workspace-selftest'
  Require-Absent $selfRoot
  try {
    Initialize-SecureWorkspace $selfRoot
    $full = [int64][System.Security.AccessControl.FileSystemRights]::FullControl
    $inheritBoth = [int]([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
    $baseRules = @($currentSid,'S-1-5-18','S-1-5-32-544') | ForEach-Object {
      [pscustomobject]@{Sid=$_;Type='Allow';Inherited=$false;Rights=$full;Inheritance=$inheritBoth;Propagation=0}
    }
    Test-ExactWorkspaceAclModel $currentSid $true $baseRules
    $mutations = @(
      { param($r) $r[0].Rights=[int64][System.Security.AccessControl.FileSystemRights]::ReadAndExecute },
      { param($r) $r[0].Inheritance=[int][System.Security.AccessControl.InheritanceFlags]::ContainerInherit },
      { param($r) $r[0].Inheritance=[int][System.Security.AccessControl.InheritanceFlags]::ObjectInherit },
      { param($r) $r[0].Propagation=[int][System.Security.AccessControl.PropagationFlags]::InheritOnly },
      { param($r) $r[0].Inherited=$true },
      { param($r) $r[1].Sid=$currentSid },
      { param($r) $r[0].Type='Deny' },
      { param($r) $r += [pscustomobject]@{Sid='S-1-1-0';Type='Allow';Inherited=$false;Rights=$full;Inheritance=$inheritBoth;Propagation=0}; return ,$r }
    )
    foreach ($mutation in $mutations) {
      $copy = @($baseRules | ForEach-Object { [pscustomobject]@{Sid=$_.Sid;Type=$_.Type;Inherited=$_.Inherited;Rights=$_.Rights;Inheritance=$_.Inheritance;Propagation=$_.Propagation} })
      $changed = & $mutation $copy; if ($null -ne $changed) { $copy = @($changed) }
      try { Test-ExactWorkspaceAclModel $currentSid $true $copy; throw 'ACL_SHAPE_MISSED' }
      catch { if ($_.Exception.Message -ne 'WORKSPACE_ACL') { throw 'ACL_SHAPE_TEST_FAILED' } }
    }
    $child = Join-Path $selfRoot 'child'; New-Item -ItemType Directory -Path $child | Out-Null
    $file = Join-Path $child 'file.bin'; [IO.File]::WriteAllText($file,'PAL-P8-ACL')
    Require-TrustedAcl 'JDK_ROOT' $child; Require-TrustedAcl 'JAVA' $file
    $acl = Get-Acl -LiteralPath $child
    $everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $bad = [System.Security.AccessControl.FileSystemAccessRule]::new($everyone,[System.Security.AccessControl.FileSystemRights]::Write,
      [System.Security.AccessControl.AccessControlType]::Allow)
    [void]$acl.AddAccessRule($bad); Set-Acl -LiteralPath $child -AclObject $acl
    try { Require-TrustedAcl 'JDK_ROOT' $child; throw 'ACL_SELF_TEST_MISSED' }
    catch { if ($_.Exception.Message -ne 'ACL_DIAG_JDK_ROOT_UNTRUSTED_WRITE_ACE') { throw 'ACL_SELF_TEST_FAILED' } }
    $readAce = @([pscustomobject]@{Sid='S-1-1-0';Type='Allow';Rights=[int64][System.Security.AccessControl.FileSystemRights]::ReadAndExecute})
    $writeAce = @([pscustomobject]@{Sid='S-1-1-0';Type='Allow';Rights=[int64][System.Security.AccessControl.FileSystemRights]::Write})
    foreach ($label in @('WORKSPACE','JDK_ROOT','BIN','JAVA')) {
      if ((New-AclDiagnosticToken $label 'ACL_READ_FAILED') -ne "ACL_DIAG_${label}_ACL_READ_FAILED") { throw 'ACL_CLASSIFIER_TEST_FAILED' }
      if ((New-AclDiagnosticToken $label 'OWNER_UNTRUSTED') -ne "ACL_DIAG_${label}_OWNER_UNTRUSTED") { throw 'ACL_CLASSIFIER_TEST_FAILED' }
      if ((New-AclDiagnosticToken $label 'UNTRUSTED_WRITE_ACE') -ne "ACL_DIAG_${label}_UNTRUSTED_WRITE_ACE") { throw 'ACL_CLASSIFIER_TEST_FAILED' }
      if ((New-AclDiagnosticToken $label 'CREATOR_OWNER_UNTRUSTED') -ne "ACL_DIAG_${label}_CREATOR_OWNER_UNTRUSTED") { throw 'ACL_CLASSIFIER_TEST_FAILED' }
      if ((New-AclDiagnosticToken $label 'ACL_MODEL_INVALID') -ne "ACL_DIAG_${label}_ACL_MODEL_INVALID") { throw 'ACL_CLASSIFIER_TEST_FAILED' }
    }
    if ((Get-TrustedAclModelReason 'S-1-1-0' $readAce) -ne 'OWNER_UNTRUSTED' -or
      (Get-TrustedAclModelReason $currentSid $writeAce) -ne 'UNTRUSTED_WRITE_ACE' -or
      (Get-TrustedAclModelReason 'S-1-1-0' @([pscustomobject]@{Sid='S-1-3-0';Type='Allow';Rights=[int64][System.Security.AccessControl.FileSystemRights]::Write})) -ne 'CREATOR_OWNER_UNTRUSTED' -or
      (Get-TrustedAclModelReason $currentSid @([pscustomobject]@{Sid='';Type='Allow';Rights=1})) -ne 'ACL_MODEL_INVALID' -or
      (Get-TrustedAclModelReason $currentSid @([pscustomobject]@{Sid='S-1-1-0';Type='UNKNOWN';Rights=[int64][System.Security.AccessControl.FileSystemRights]::Write})) -ne 'ACL_MODEL_INVALID' -or
      (Get-TrustedAclModelReason $currentSid @([pscustomobject]@{Sid='S-1-1-0';Type='Allow';Rights='sensitive@example.invalid'})) -ne 'ACL_MODEL_INVALID' -or
      (Get-TrustedAclModelReason $currentSid @([pscustomobject]@{Sid='S-1-1-0';Type='Allow'})) -ne 'ACL_MODEL_INVALID' -or
      (Get-TrustedAclModelReason $currentSid @($null)) -ne 'ACL_MODEL_INVALID' -or
      (Get-TrustedAclModelReason $currentSid $null) -ne 'ACL_MODEL_INVALID' -or
      (New-AclDiagnosticToken 'SENSITIVE_PATH_TEXT' 'sensitive@example.invalid') -ne 'ACL_DIAG_WORKSPACE_ACL_MODEL_INVALID') { throw 'ACL_CLASSIFIER_TEST_FAILED' }
    Write-Output 'SECURE_WORKSPACE_DACL_EXACT=True'
    Write-Output 'SECURE_WORKSPACE_DESCENDANTS_TRUSTED=True'
    Write-Output 'SECURE_WORKSPACE_UNTRUSTED_WRITE_REJECTED=True'
    Write-Output 'SECURE_WORKSPACE_EXACT_RULE_SHAPE_REJECTS_MUTATIONS=True'
    Write-Output 'SECURE_WORKSPACE_FIXED_ACL_CLASSIFIER_PASS'
  } finally { if (Test-Path -LiteralPath $selfRoot) { Remove-ValidatedRoot $selfRoot 'C:\Users\JVPAN\AppData\Local\Temp' } }
  Require-Absent $selfRoot; Write-Output 'SECURE_WORKSPACE_CLEANUP_PASS'; exit 0
}

$stdout = Join-Path $tempRoot 'firebase-stdout.log'; $stderr = Join-Path $tempRoot 'firebase-stderr.log'
$classOut = Join-Path $tempRoot 'classifier.log'; $classErr = Join-Path $tempRoot 'classifier-error.log'
$runCode = 1; $lastStage = 'PROVENANCE'; $fixedReason = 'UNKNOWN'; $rulesPhase = 'PHASE_UNDETERMINED'
$emulatorExit = $null; $cleanupPassed = $false; $cleanupPreserved = $false; $workspaceCreated = $false
$aclObject = $null; $aclReason = $null
try {
  Set-Location -LiteralPath $repo
  Require-OwnedFile $node 92825416 '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237'
  Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
  $lastStage = 'STATIC'
  Require-OwnedFile $staticBoundary 7287 'b677c5a4cf78b7073ec9def382a1b91f769288fae756282681b53ef96267f106'
  & $node --test $staticBoundary
  if ($LASTEXITCODE -ne 0) { throw 'STATIC_BOUNDARY_FAILED' }
  $lastStage = 'SOURCE_HASHES'
  $expected = @{
    'firebase.package9.public-bearer-emulator.json'='a8d09a7c04da46d6c7e36113c9b659f8e2da64d037b8864811720803d5ec6e7e'
    'tests/security-emulator/package9-public-bearer.emulator.test.mjs'='4832c9a2ec264d944d9da22bdd8dc2f6de91c926fd646754988f7cde2b2cda2c'
    'firestore.rules'='1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
    'functions/public-capability-policy.js'='9d689830f9cb76a13a7f8078e0df431af8d8cfe88e34a6f5338ae0767e6529e0'
    'assets/js/security/public-links.js'='96a4b3e435ccd786982aaf53c0035aa4febd6265f032c303ed110ed2cf5f8034'
    'tools/package9-public-bearer-phase-classifier.js'='eadc8b374c55e82c0bad253b2760b568de008064184b9134f790cf1b96f862ea'
  }
  foreach ($entry in $expected.GetEnumerator()) { if ((Hash-Of (Join-Path $repo $entry.Key)) -ne $entry.Value) { throw 'SOURCE_HASH_MISMATCH' } }
  $lastStage = 'CLI_VERSION'
  if ((& $cli --version 2>$null).Trim() -ne '14.11.0') { throw 'CLI_VERSION_MISMATCH' }
  $lastStage = 'TEMP_PREFLIGHT'
  Require-Absent $tempRoot; Require-PortsClear
  New-Item -ItemType Directory -Path $tempRoot | Out-Null
  $workspaceCreated = $true
  Set-ExactWorkspaceAcl $tempRoot; Require-ExactWorkspaceAcl $tempRoot; Require-TrustedAcl 'WORKSPACE' $tempRoot
  $lastStage = 'JDK_DOWNLOAD'
  try { Invoke-WebRequest -Uri 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' -OutFile $tempZip }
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
  $rulesPhase = Get-FixedPhase $record
  $lastStage = 'RULES_EVIDENCE'
  if ($record -ne 'PHASE=PASS;COMPLETE=1;VALID=1' -or $result.ExitCode -ne 0) { throw 'PUBLIC_BEARER_MATRIX_FAILED' }
  $combined = (Get-Content -LiteralPath $stdout -Raw) + "`n" + (Get-Content -LiteralPath $stderr -Raw)
  if ($combined -notmatch '# tests 7' -or $combined -notmatch '# pass 7' -or $combined -notmatch '# fail 0' -or $combined -notmatch '# skipped 0') { throw 'SEVEN_TEST_SUMMARY_MISSING' }
  Write-Output 'PACKAGE9_PUBLIC_BEARER_DEMO_PASS'; $runCode = 0
} catch {
  $token = $_.Exception.Message
  if ($token -match '^ACL_DIAG_(WORKSPACE|JDK_ROOT|BIN|JAVA)_(ACL_READ_FAILED|OWNER_UNTRUSTED|UNTRUSTED_WRITE_ACE|CREATOR_OWNER_UNTRUSTED|ACL_MODEL_INVALID)$') {
    $aclObject=$Matches[1]; $aclReason=$Matches[2]; $fixedReason='JDK'
  } else { $fixedReason = Get-FixedReason $token }
  $runCode = 1
} finally {
  $lastStageBeforeCleanup = $lastStage; $lastStage = 'CLEANUP'
  try {
    $cleanupState = Invoke-OwnedWorkspaceCleanup $workspaceCreated { Remove-ExactArtifacts }
    Require-PortsClear
    if ($cleanupState -eq 'CLEANED') { $cleanupPassed = $true } else { $cleanupPreserved = $true }
  } catch { $fixedReason = 'CLEANUP'; $runCode = 1 }
}
if ($runCode -ne 0) {
  Write-Output "DIAG_RUNNER_STAGE=$lastStageBeforeCleanup"
  Write-Output "DIAG_RUNNER_REASON=$fixedReason"
  Write-Output "DIAG_PUBLIC_BEARER_PHASE=$rulesPhase"
  if ($null -ne $aclObject -and $null -ne $aclReason) { Write-Output "DIAG_ACL_OBJECT=$aclObject"; Write-Output "DIAG_ACL_REASON=$aclReason" }
  if ($emulatorExit -is [int]) { Write-Output "DIAG_CHILD_EXIT=$emulatorExit" }
  Write-Output 'PACKAGE9_PUBLIC_BEARER_DEMO_FAIL'
}
if ($cleanupPassed) { Write-Output 'PACKAGE9_PUBLIC_BEARER_CLEANUP_PASS' }
elseif ($cleanupPreserved) { Write-Output 'PACKAGE9_PUBLIC_BEARER_CLEANUP_PRESERVED' }
else { Write-Output 'PACKAGE9_PUBLIC_BEARER_CLEANUP_FAIL' }
exit $runCode
