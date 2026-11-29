param([switch]$SelfTest, [switch]$AclFailureSelfTest, [switch]$StartupSelfTest)

# Dedicated fixed email-setup profile. This reuses the reviewed bounded
# launcher machinery, but the profile cannot be selected by a caller.
$EmailSetup = $true

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$expectedPwsh = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$expectedPsHome = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell'
$expectedSecurityModule = Join-Path $expectedPsHome 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
$expectedSecurityAssembly = Join-Path $expectedPsHome 'Microsoft.PowerShell.Security.dll'

function Require-RunnerSecurityContract(
  [scriptblock]$commandProvider = { param($name) @(Microsoft.PowerShell.Core\Get-Command -Name $name -All -ErrorAction Stop) },
  [scriptblock]$processProvider = { [Environment]::ProcessPath }
) {
  try {
    $processPath = [string](& $processProvider)
    if ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion.ToString() -ne '7.6.5' -or
      -not [StringComparer]::OrdinalIgnoreCase.Equals($processPath, $expectedPwsh) -or
      -not [StringComparer]::OrdinalIgnoreCase.Equals($PSHOME, $expectedPsHome)) {
      throw 'host'
    }
    foreach ($name in @('Get-Acl','Set-Acl')) {
      $commands = @(& $commandProvider $name)
      if ($commands.Count -ne 1) { throw 'count' }
      $command = $commands[0]
      if ([string]$command.Name -ne $name -or [string]$command.CommandType -ne 'Cmdlet' -or
        [string]$command.Source -ne 'Microsoft.PowerShell.Security' -or
        [string]$command.ModuleName -ne 'Microsoft.PowerShell.Security' -or
        $command.Version.ToString() -ne '7.0.0.0' -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals([string]$command.Module.Path, $expectedSecurityModule) -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals(
          [string]$command.ImplementingType.Assembly.Location, $expectedSecurityAssembly)) {
        throw 'command'
      }
    }
  } catch { throw 'HOST_SECURITY_CONTRACT' }
}

try { Require-RunnerSecurityContract }
catch { Write-Output 'PACKAGE9_EMAIL_SETUP_STARTUP_FAIL'; exit 1 }

if ($StartupSelfTest) {
  if ($SelfTest -or $AclFailureSelfTest) {
    Write-Output 'PACKAGE9_EMAIL_SETUP_STARTUP_FAIL'; exit 1
  }
  $missingDenied = $false
  $missingProvider = { param($name) @() }
  try { Require-RunnerSecurityContract -commandProvider $missingProvider }
  catch { $missingDenied = $_.Exception.Message -eq 'HOST_SECURITY_CONTRACT' }
  $driftDenied = $false
  $driftProvider = { param($name) @([pscustomobject]@{Name=$name;CommandType='Function';
      Source='Unexpected';ModuleName='Unexpected';Version=[version]'0.0.0.0';
      Module=[pscustomobject]@{Path='X'};
      ImplementingType=[pscustomobject]@{Assembly=[pscustomobject]@{Location='X'}}}) }
  try { Require-RunnerSecurityContract -commandProvider $driftProvider }
  catch { $driftDenied = $_.Exception.Message -eq 'HOST_SECURITY_CONTRACT' }
  if (-not $missingDenied -or -not $driftDenied) {
    Write-Output 'PACKAGE9_EMAIL_SETUP_STARTUP_FAIL'; exit 1
  }
  Write-Output 'PACKAGE9_EMAIL_SETUP_STARTUP_SELFTEST_PASS'; exit 0
}

$repo = 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$node = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
$pnpmEntry = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\node_modules\pnpm\bin\pnpm.mjs'
$pnpmBundle = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\node_modules\pnpm\dist\pnpm.mjs'
$cli = 'C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$project = 'demo-pal-package9-factor-transactions'
$config = Join-Path $repo 'firebase.package9.factor-emulator.json'
$testFile = Join-Path $repo 'tests\security-emulator\package9-factor-transactions.emulator.test.mjs'
$classifier = Join-Path $repo 'tools\package9-factor-transaction-phase-classifier.js'
$staticBoundary = Join-Path $repo 'tests\package9-factor-launcher-boundary.test.mjs'
$depsManifest = Join-Path $repo 'tools\package9-factor-emulator-deps\package.json'
$depsLock = Join-Path $repo 'tools\package9-factor-emulator-deps\pnpm-lock.yaml'
$depsPreflight = Join-Path $repo 'tools\package9-factor-firestore-preflight.cjs'
$tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-transaction-a28b44b'
$emulatorHost = '127.0.0.1:8087'
$ports = @(8087, 4400, 9150, 8285)
if ($EmailSetup) {
  $project = 'demo-pal-package9-email-setup-outcome'
  $config = Join-Path $repo 'firebase.package9.email-setup-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\package9-email-setup.emulator.test.mjs'
  $classifier = Join-Path $repo 'tools\package9-email-setup-phase-classifier.js'
  $staticBoundary = Join-Path $repo 'tests\package9-email-setup-runner-boundary.test.mjs'
  $classifierBoundary = Join-Path $repo 'tests\package9-email-setup-classifier.test.cjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-email-setup-outcome-r01'
  $emulatorHost = '127.0.0.1:8098'
  $ports = @(8098, 4418, 9150, 8285)
}
$tempZip = Join-Path $tempRoot 'microsoft-jdk-21.0.12.1.zip'
$tempDeps = Join-Path $tempRoot 'deps'
$tempStore = Join-Path $tempRoot 'pnpm-store'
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
    '^(DEPENDENCY_INSTALL|DEPENDENCY_PREFLIGHT|DEPENDENCY_OUTPUT)$' { 'DEPENDENCY'; break }
    '^COMMAND_PREP$' { 'PROVENANCE'; break }
    '^PROCESS_START_FAILED$' { 'PROCESS_START'; break }
    '^PROCESS_TIMEOUT$' { 'PROCESS_TIMEOUT'; break }
    '^STREAM_DRAIN_FAILED$' { 'STREAM_DRAIN'; break }
    '^(CLASSIFIER_FAILED|BOUNDED_FILE_INVALID)$' { 'CLASSIFIER'; break }
    '^FACTOR_MATRIX_FAILED$' { 'FACTOR_MATRIX'; break }
    '^EMAIL_SETUP_MATRIX_FAILED$' { 'EMAIL_SETUP_MATRIX'; break }
    '^TEST_SUMMARY_MISSING$' { 'TEST_SUMMARY'; break }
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
function Set-FixedRunEnvironment([string]$projectId, [string]$hostName, [bool]$qProfile, [scriptblock]$provider = {
  param($fixedProject,$fixedHost,$fixedQ)
  [Environment]::SetEnvironmentVariable('CI','1','Process')
  [Environment]::SetEnvironmentVariable('FIREBASE_CLI_DISABLE_UPDATE_CHECK','1','Process')
  [Environment]::SetEnvironmentVariable('GCLOUD_PROJECT',$fixedProject,'Process')
  [Environment]::SetEnvironmentVariable('FIREBASE_CONFIG',('{"projectId":"' + $fixedProject + '"}'),'Process')
  [Environment]::SetEnvironmentVariable('FIRESTORE_EMULATOR_HOST',$fixedHost,'Process')
  if ($fixedQ) {
    [Environment]::SetEnvironmentVariable('GOOGLE_CLOUD_PROJECT',$fixedProject,'Process')
    [Environment]::SetEnvironmentVariable('FIREBASE_PROJECT_ID',$fixedProject,'Process')
  }
}) {
  try { $null = & $provider $projectId $hostName $qProfile; 'PASS' } catch { 'RUN_ENV_FIXED' }
}
function Require-EmailSetupInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-package9-email-setup-outcome') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8098') { throw 'RUN_ENV_FIXED' }
  $inheritedConfig = [Environment]::GetEnvironmentVariable('FIREBASE_CONFIG','Process')
  if (-not [string]::IsNullOrEmpty($inheritedConfig)) {
    try { $parsed = $inheritedConfig | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'RUN_ENV_FIXED' }
    if ($null -ne $parsed.projectId -and $parsed.projectId -ne 'demo-pal-package9-email-setup-outcome') { throw 'RUN_ENV_FIXED' }
  }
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
function Initialize-SecureWorkspace([string]$path, [ref]$created,
  [scriptblock]$aclSetter = { param($p) Set-ExactWorkspaceAcl $p }) {
  Require-Absent $path
  New-Item -ItemType Directory -Path $path -ErrorAction Stop | Out-Null
  $created.Value = $true
  & $aclSetter $path
  Require-ExactWorkspaceAcl $path; Require-TrustedAcl 'WORKSPACE' $path
}
function Get-FixedPhase([string]$record) {
  if ($record -match '^PHASE=(PASS|SOURCE_LOAD_WARNING|MALFORMED_EVIDENCE|MATRIX_INCOMPLETE|CHILD_NONZERO|SKIPPED);COMPLETE=[01];VALID=[01]$') { return $Matches[1] }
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

if ($AclFailureSelfTest) {
  $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-runner-acl-failure-a28b44b'
  if ($EmailSetup) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-email-setup-outcome-runner-acl-failure-r01' }
  $partialCreated = $false; $observedFailure = $false; $cleanupFailed = $false
  try {
    Require-Absent $partialRoot
    Initialize-SecureWorkspace $partialRoot ([ref]$partialCreated) { param($p) throw 'WORKSPACE_ACL' }
  } catch { if ($_.Exception.Message -eq 'WORKSPACE_ACL') { $observedFailure = $true } }
  finally {
    if ($partialCreated -and (Test-Path -LiteralPath $partialRoot)) {
      try { Remove-ValidatedRoot $partialRoot 'C:\Users\JVPAN\AppData\Local\Temp' } catch { $cleanupFailed = $true }
    }
  }
  if (-not $observedFailure -or -not $partialCreated -or $cleanupFailed -or (Test-Path -LiteralPath $partialRoot)) {
    if ($EmailSetup) { Write-Output 'PACKAGE9_EMAIL_SETUP_ACL_FAILURE_SELFTEST_FAIL' }
    else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_ACL_FAILURE_SELFTEST_FAIL' }
    exit 1
  }
  if ($EmailSetup) { Write-Output 'PACKAGE9_EMAIL_SETUP_ACL_FAILURE_SELFTEST_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_ACL_FAILURE_SELFTEST_PASS' }
  exit 0
}

if ($SelfTest) {
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-runner-selftest-a28b44b'
  if ($EmailSetup) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-email-setup-outcome-runner-selftest-r01' }
  $selfOut = Join-Path $selfRoot 'self-out.log'; $selfErr = Join-Path $selfRoot 'self-err.log'
  $timeoutOut = Join-Path $selfRoot 'timeout-out.log'; $timeoutErr = Join-Path $selfRoot 'timeout-err.log'
  $selfCreated = $false; $selfFailed = $false
  try {
    Require-Absent $selfRoot
    Initialize-SecureWorkspace $selfRoot ([ref]$selfCreated)
    $result = Invoke-Bounded $node @('-e',"process.stdout.write('PAL P9 EMAIL SETUP RUNNER SELF TEST')") $selfRoot $selfOut $selfErr 5000
    if ($result.ExitCode -ne 0 -or
        (Get-Content -LiteralPath $selfOut -Raw) -ne 'PAL P9 EMAIL SETUP RUNNER SELF TEST' -or
        (Get-Item -LiteralPath $selfErr).Length -ne 0) { throw 'SELF_TEST_PROCESS' }
    $timedOut = $false
    try {
      $script = "const {spawn}=require('child_process');spawn(process.execPath,['-e','setInterval(()=>{},1000)']);setInterval(()=>{},1000)"
      $null = Invoke-Bounded $node @('-e',$script) $selfRoot $timeoutOut $timeoutErr 500
    } catch { if ($_.Exception.Message -eq 'PROCESS_TIMEOUT') { $timedOut = $true } else { throw } }
    if (-not $timedOut) { throw 'SELF_TEST_TIMEOUT' }
    foreach ($path in @($selfOut,$selfErr,$timeoutOut,$timeoutErr)) {
      Require-BoundedChildFile $path $selfRoot 4096
    }
  } catch { $selfFailed = $true }
  finally {
    if ($selfCreated -and (Test-Path -LiteralPath $selfRoot)) {
      try { Remove-ValidatedRoot $selfRoot 'C:\Users\JVPAN\AppData\Local\Temp' } catch { $selfFailed = $true }
    }
  }
  if ($selfFailed -or (Test-Path -LiteralPath $selfRoot)) {
    if ($EmailSetup) { Write-Output 'PACKAGE9_EMAIL_SETUP_RUNNER_SELFTEST_FAIL' }
    else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_FAIL' }
    exit 1
  }
  if ($EmailSetup) { Write-Output 'PACKAGE9_EMAIL_SETUP_RUNNER_SELFTEST_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_PASS' }
  exit 0
}

$stdout = Join-Path $tempRoot 'firebase-stdout.log'; $stderr = Join-Path $tempRoot 'firebase-stderr.log'
$classOut = Join-Path $tempRoot 'classifier.log'; $classErr = Join-Path $tempRoot 'classifier-error.log'
$runCode = 1; $lastStage = 'PROVENANCE'; $fixedReason = 'UNKNOWN'; $emailSetupPhase = 'PHASE_UNDETERMINED'
$emulatorExit = $null; $cleanupPassed = $false; $aclObject = $null; $aclReason = $null; $workspaceCreated = $false
try {
  $lastStage = 'TEMP_ABSENCE'
  if ($EmailSetup) { Require-EmailSetupInheritedEnvironment }
  Require-Absent $tempRoot
  Set-Location -LiteralPath $repo
  $lastStage = 'TOOL_NODE'
  Require-OwnedFile $node 92825416 '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237'
  $lastStage = 'TOOL_PNPM_ENTRY'
  Require-OwnedFile $pnpmEntry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  $lastStage = 'TOOL_PNPM_BUNDLE'
  Require-OwnedFile $pnpmBundle 13891041 'ddc64218bc85fb88d28b5def06eb01fafb39cb67f7a9465ce736456658cc7f11'
  $lastStage = 'TOOL_FIREBASE_CLI'
  Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
  $lastStage = 'STATIC'
  if ($EmailSetup) {
    Require-OwnedFile $staticBoundary 8278 '2a73828d4435929753d34b0bcfd5197cc40c535758980c1dc28bc0525f2370de'
    Require-OwnedFile $classifierBoundary 2164 '22fac4a3b87c58128a2f5ef2f480e08dc8cd3487888928bc2b6b4f62cb73479f'
  }
  else { Require-OwnedFile $staticBoundary 8812 'a214f98d6447032e01bd9efd05a38f946ae9c8caa548a84a52f6a6cd14e8b952' }
  if ($EmailSetup) { & $node --test $staticBoundary $classifierBoundary }
  else { & $node --test $staticBoundary }
  if ($LASTEXITCODE -ne 0) { throw 'STATIC_BOUNDARY_FAILED' }
  if ((& $node --version 2>$null).Trim() -ne 'v24.19.0') { throw 'FILE_PROVENANCE' }
  $lastStage = 'SOURCE_HASHES'
  $expected = @{
    'firebase.package9.factor-emulator.json'='244dc51578695a9be43a7b22169964ac2d5230293a6408114b71182b72eb1604'
    'firestore.package9.factor-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'
    'tests/security-emulator/package9-factor-transactions.emulator.test.mjs'='0c9f34b4820251c7b1c4984e26da7855a359f929deb4418f7df598f47a6b6f3e'
    'tests/package9-factor-emulator-boundary.test.mjs'='61a2928aac44fb0bd3fc4496aec990322de8fe92bf8828a25b18874bdaa361ea'
    'functions/privileged-factor-operation-coordinator.js'='13186b067ebac0a1f115f1b497b0e762fbf47b82a2d0e4fd454bb1c0285bee33'
    'functions/privileged-factor-transaction-adapter.js'='0d4e0c4c0376e853ab05ff04f276033c486f3dd06405bbbf185932ffb35f9d15'
    'functions/privileged-factor-recovery-policy.js'='f6088b8e89289ce044b58d0de34bf9f5d89c779aafbccdd3f3f1225dbe024e2e'
    'functions/privileged-factor-receipt.js'='7fe4842f5be76e090be39e65c1bbcf178b2908e28b5ea716ba033038d9d54036'
    'functions/privileged-factor-recovery-mechanism.js'='0150b91a203999a4439e9279e1ade0e0a6dbaedab54563173da3b7b7d7c94f5a'
    'functions/privileged-factor-recovery-transaction-adapter.js'='9d218b03685e1b3eb09e77d4cb67dcdd2e22d83cdd91b4872c59c12668fd52b9'
    'functions/privileged-factor-recovery-security-event.js'='8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe'
    'functions/privileged-factor-recovery-resume-contract.js'='b2e85578a6953dca21ae9769324b469d094fb911f738be77bfe4f679cc00ea95'
    'functions/privileged-factor-recovery-proof-issuer.js'='0bb967157391dfd2f76abe54a6811242b92c0bd510026a31207b74c96ffef080'
    'functions-employee-link/privileged-auth-policy.js'='cdef86b7bcb333a96f700465c3d8aad2dc003d4657379649069bb56fc7a0df76'
    'tools/package9-factor-transaction-phase-classifier.js'='6408151dde2e84efae40df10b2f74fb453c1f2a70d8b883f0b400e3ea6ff1d6d'
    'tests/package9-factor-transaction-classifier.test.cjs'='1ae5d9107c19fd02f3fb2f0ab271a32dc31a974fa4ffa6b92065bb3e74a6a1ab'
    'tools/package9-factor-emulator-deps/package.json'='f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc'
    'tools/package9-factor-emulator-deps/pnpm-lock.yaml'='483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8'
    'tools/package9-factor-firestore-preflight.cjs'='840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
  }
  if ($EmailSetup) {
    $expected = @{
      'firebase.package9.email-setup-emulator.json'='9c512a71f171ec46e3c6d2a2114aba78f45522cda9b745e42414e4c84a2ebb9d'
      'firestore.package9.factor-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'
      'tests/security-emulator/package9-email-setup.emulator.test.mjs'='8c89ddca2799b107892d0678283e466b0d2707305eace146d380c4bf4cdab2ed'
      'tests/security-emulator/package9-disabled-origin-finalization-fixture-lifecycle.mjs'='60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f'
      'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs'='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d'
      'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs'='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7'
      'tests/package9-email-setup-emulator-preparation-boundary.test.mjs'='d1b29c9e4d8c5c7ae1609d6bb99d3e971445eeaf6cc7bb42a7d8f790bff4e365'
      'tests/package9-email-setup-classifier.test.cjs'='22fac4a3b87c58128a2f5ef2f480e08dc8cd3487888928bc2b6b4f62cb73479f'
      'tools/package9-email-setup-phase-classifier.js'='04fee3e4ce890777b64892faa9fd5c820a62f11acdeed4b3643c62643ed54372'
      'functions-account-admin/new-staff-email-setup-activation-policy.js'='53a21675dc5140ad5f00622b4ead038cf485edd3b08959a4c5dd7d82653c6ed8'
      'functions-account-admin/new-staff-email-setup-transaction-adapter.js'='874ba57e15ecdaf4fc198ac081b99d1ffe10326ad0f1ef6521212899e6fe5105'
      'functions-account-admin/new-staff-email-setup-firestore-store.js'='59bee45a271b1dddd8dd5cd1936b26cf11bea1e85a5254012c5f78a339a07a75'
      'functions-account-admin/new-staff-email-setup-activation-outcome-policy.js'='e142f2802095cff0dfe590c64c9b545f91a927490cdbf12dba5287e8906a2d1e'
      'functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js'='6ca574cd5a0516bf2022ad3d90038fd2eee0dda6ce6ae163fbdd96308d629521'
      'functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js'='0709b6dd688de35e7d94f0cffc8df544d466a532ddd9d04ffbb29849516db641'
      'functions-account-admin/new-staff-provenance-policy.js'='5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76'
      'functions-account-admin/new-staff-create-receipt-transaction-adapter.js'='d80ad8e98ad89ed75956cd0a63265834517c61987121f7b6d9f5ed79bae72bfc'
      'functions-account-admin/new-staff-create-receipt-firestore-store.js'='467ef89cec0d291062cc6338cb5a4fa0cd22ce9a2ff90265036077330d69c05e'
      'functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js'='38d252836a69fb2020a8b42fbbe3464fd67da5314d6ab30a0098e66c8b0ae718'
      'functions-account-admin/new-staff-email-setup-invitation-possession-policy.js'='01fcee52583a9542d269be4aef8c5f1412e43afa6fac99f6cd0918b12606880b'
      'functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js'='c5383e35e5ed0720047cebf2881e1c434c43cb4874a69f788f221f7b52a4e0a0'
      'functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js'='9b81f8e296baf3a3f89cf9da7fced2137e05865b6875eb639a5a6413b3f58085'
      'tools/package9-factor-emulator-deps/package.json'='f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc'
      'tools/package9-factor-emulator-deps/pnpm-lock.yaml'='483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8'
      'tools/package9-factor-firestore-preflight.cjs'='840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
    }
  }
  foreach ($entry in $expected.GetEnumerator()) { if ((Hash-Of (Join-Path $repo $entry.Key)) -ne $entry.Value) { throw 'SOURCE_HASH_MISMATCH' } }
  $lastStage = 'CLI_VERSION'
  if ((& $cli --version 2>$null).Trim() -ne '14.11.0') { throw 'CLI_VERSION_MISMATCH' }
  $lastStage = 'TEMP_PREFLIGHT'
  Require-PortsClear
  Initialize-SecureWorkspace $tempRoot ([ref]$workspaceCreated)
  $pnpmVersionOut = Join-Path $tempRoot 'pnpm-version-stdout.log'; $pnpmVersionErr = Join-Path $tempRoot 'pnpm-version-stderr.log'
  $pnpmVersionResult = Invoke-Bounded $node @($pnpmEntry,'--version') $tempRoot $pnpmVersionOut $pnpmVersionErr 10000
  Require-BoundedChildFile $pnpmVersionOut $tempRoot 32; Require-BoundedChildFile $pnpmVersionErr $tempRoot 32
  if ($pnpmVersionResult.ExitCode -ne 0 -or
      (Get-Content -LiteralPath $pnpmVersionOut -Raw).Trim() -ne '11.25.0' -or
      (Get-Item -LiteralPath $pnpmVersionErr).Length -ne 0) { throw 'DEPENDENCY_INSTALL' }
  $lastStage = 'DEPENDENCY_INSTALL'
  $null = New-Item -ItemType Directory -Path $tempDeps
  Copy-Item -LiteralPath $depsManifest -Destination (Join-Path $tempDeps 'package.json')
  Copy-Item -LiteralPath $depsLock -Destination (Join-Path $tempDeps 'pnpm-lock.yaml')
  $depsOut = Join-Path $tempRoot 'dependency-stdout.log'; $depsErr = Join-Path $tempRoot 'dependency-stderr.log'
  $depsResult = Invoke-Bounded $node @($pnpmEntry,'install','--frozen-lockfile','--ignore-scripts','--prod',
    '--store-dir',$tempStore,'--config.confirmModulesPurge=false') $tempDeps $depsOut $depsErr 120000
  Require-BoundedChildFile $depsOut $tempRoot 2097152; Require-BoundedChildFile $depsErr $tempRoot 2097152
  if ($depsResult.ExitCode -ne 0) { throw 'DEPENDENCY_INSTALL' }
  Set-FixedEnvironmentValue 'PAL_PACKAGE9_FACTOR_DEPS_ROOT' $tempDeps 'RUN_ENV_FIXED'
  $lastStage = 'DEPENDENCY_PREFLIGHT'
  $preOut = Join-Path $tempRoot 'preflight-stdout.log'; $preErr = Join-Path $tempRoot 'preflight-stderr.log'
  $preResult = Invoke-Bounded $node @($depsPreflight) $tempRoot $preOut $preErr 10000
  Require-BoundedChildFile $preOut $tempRoot 256; Require-BoundedChildFile $preErr $tempRoot 256
  if ($preResult.ExitCode -ne 0 -or
      (Get-Content -LiteralPath $preOut -Raw) -ne 'PACKAGE9_FACTOR_FIRESTORE_DEPENDENCY_PASS' -or
      (Get-Item -LiteralPath $preErr).Length -ne 0) { throw 'DEPENDENCY_PREFLIGHT' }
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
  $lastStage = 'RUN_ENV_FIXED'; if ((Set-FixedRunEnvironment $project $emulatorHost ([bool]$EmailSetup)) -ne 'PASS') { throw 'RUN_ENV_FIXED' }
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
  $classArguments = @($classifier,[string]$result.ExitCode,$stdout,$stderr)
  $classResult = Invoke-Bounded $node $classArguments $tempRoot $classOut $classErr 10000
  Require-BoundedChildFile $classOut $tempRoot 256; Require-BoundedChildFile $classErr $tempRoot 256
  if ($classResult.ExitCode -ne 0 -or (Get-Item $classErr).Length -ne 0) { throw 'CLASSIFIER_FAILED' }
  $record = (Get-Content -LiteralPath $classOut -Raw).Trim()
  $emailSetupPhase = Get-FixedPhase $record
  $lastStage = 'EMAIL_SETUP_EVIDENCE'
  if ($record -ne 'PHASE=PASS;COMPLETE=1;VALID=1' -or $result.ExitCode -ne 0) {
    if ($EmailSetup) { throw 'EMAIL_SETUP_MATRIX_FAILED' }
    throw 'FACTOR_MATRIX_FAILED'
  }
  $combined = (Get-Content -LiteralPath $stdout -Raw) + "`n" + (Get-Content -LiteralPath $stderr -Raw)
  if ($EmailSetup) {
    if ($combined -notmatch '(?m)^# tests 1$' -or $combined -notmatch '(?m)^# pass 1$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_EMAIL_SETUP_EMULATOR_PASS'
  } else {
    if ($combined -notmatch '# tests 3' -or $combined -notmatch '# pass 3' -or $combined -notmatch '# fail 0') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_PASS'
  }
  $runCode = 0
} catch {
  $token = $_.Exception.Message
  if ($token -match '^ACL_DIAG_(WORKSPACE|JDK_ROOT|BIN|JAVA)_(ACL_READ_FAILED|OWNER_UNTRUSTED|UNTRUSTED_WRITE_ACE|CREATOR_OWNER_UNTRUSTED|ACL_MODEL_INVALID)$') {
    $aclObject=$Matches[1]; $aclReason=$Matches[2]; $fixedReason='JDK'
  } else { $fixedReason = Get-FixedReason $token }
  $runCode = 1
} finally {
  $lastStageBeforeCleanup = $lastStage; $lastStage = 'CLEANUP'
  try {
    if ($workspaceCreated) { Remove-ExactArtifacts }
    Require-PortsClear; $cleanupPassed = $true
  } catch { $fixedReason = 'CLEANUP'; $runCode = 1 }
}
if ($runCode -ne 0) {
  Write-Output "DIAG_RUNNER_STAGE=$lastStageBeforeCleanup"
  Write-Output "DIAG_RUNNER_REASON=$fixedReason"
  if ($EmailSetup) { Write-Output "DIAG_EMAIL_SETUP_PHASE=$emailSetupPhase" }
  else { Write-Output "DIAG_FACTOR_PHASE=$emailSetupPhase" }
  if ($null -ne $aclObject -and $null -ne $aclReason) { Write-Output "DIAG_ACL_OBJECT=$aclObject"; Write-Output "DIAG_ACL_REASON=$aclReason" }
  if ($emulatorExit -is [int]) { Write-Output "DIAG_CHILD_EXIT=$emulatorExit" }
  if ($EmailSetup) { Write-Output 'PACKAGE9_EMAIL_SETUP_EMULATOR_FAIL' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_FAIL' }
}
if ($EmailSetup) {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_EMAIL_SETUP_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_EMAIL_SETUP_CLEANUP_FAIL' }
} else {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_FAIL' }
}
exit $runCode
