param([switch]$SelfTest, [switch]$AclFailureSelfTest, [switch]$RecoveryDelivery, [switch]$SmsCallback, [switch]$SmsReservation, [switch]$SmsBrowserReservation, [switch]$RulesAffectedKeys, [string]$Executor='')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
try {
  $aclCommand = Get-Command -Name 'Microsoft.PowerShell.Security\Get-Acl' -CommandType Cmdlet -ErrorAction Stop
  if ($aclCommand.Name -ne 'Get-Acl' -or $aclCommand.ModuleName -ne 'Microsoft.PowerShell.Security') { throw 'SECURITY_COMMAND' }
  $webRequestCommand = Get-Command -Name 'Microsoft.PowerShell.Utility\Invoke-WebRequest' -CommandType Cmdlet -ErrorAction Stop
  if ($webRequestCommand.Name -ne 'Invoke-WebRequest' -or $webRequestCommand.ModuleName -ne 'Microsoft.PowerShell.Utility') { throw 'WEB_REQUEST_COMMAND' }
} catch { Write-Output 'PACKAGE9_FACTOR_RUNNER_FAIL=SECURITY_COMMAND'; exit 1 }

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
$browserReservationBootstrap = Join-Path $repo 'tools\package9-sms-browser-reservation-bootstrap.cjs'
$browserReservationBootstrapImport = 'file:///' + $browserReservationBootstrap.Replace('\','/')
$tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-transaction-a28b44b'
$emulatorHost = '127.0.0.1:8087'
$ports = @(8087, 4400, 9150, 8285)
if (@($RecoveryDelivery,$SmsCallback,$SmsReservation,$SmsBrowserReservation,$RulesAffectedKeys).Where({ $_ }).Count -gt 1) { throw 'PROFILE_CONFLICT' }
if ($RecoveryDelivery) {
  $project = 'demo-pal-package9-recovery-delivery'
  $config = Join-Path $repo 'firebase.package9.recovery-delivery-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\package9-recovery-delivery.emulator.test.mjs'
  $staticBoundary = Join-Path $repo 'tests\package9-recovery-delivery-runner-boundary.test.mjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-recovery-delivery-r01'
  $emulatorHost = '127.0.0.1:8091'
  $ports = @(8091, 4411, 9150, 8285)
}
if ($SmsCallback) {
  $project = 'demo-pal-package9-sms-callback'
  $config = Join-Path $repo 'firebase.package9.sms-callback-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\package9-sms-callback.emulator.test.mjs'
  $classifier = Join-Path $repo 'tools\package9-sms-callback-phase-classifier.js'
  $staticBoundary = Join-Path $repo 'tests\package9-sms-callback-emulator-preparation-boundary.test.mjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-callback-r01'
  $emulatorHost = '127.0.0.1:8102'
  $ports = @(8102, 4422, 9150, 8285)
}
if ($SmsReservation) {
  $project = 'demo-pal-package9-sms-reservation'
  $config = Join-Path $repo 'firebase.package9.sms-reservation-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\package9-sms-reservation.emulator.test.mjs'
  $classifier = Join-Path $repo 'tools\package9-sms-reservation-phase-classifier.js'
  $staticBoundary = Join-Path $repo 'tests\package9-sms-reservation-emulator-preparation-boundary.test.mjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-reservation-r01'
  $emulatorHost = '127.0.0.1:8103'
  $ports = @(8103, 4423, 9150, 8285)
}
if ($SmsBrowserReservation) {
  $project = 'demo-pal-package9-sms-browser-reservation'
  $config = Join-Path $repo 'firebase.package9.sms-browser-reservation-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\package9-sms-browser-reservation.emulator.test.mjs'
  $classifier = Join-Path $repo 'tools\package9-sms-browser-reservation-phase-classifier.js'
  $staticBoundary = Join-Path $repo 'tests\package9-sms-browser-reservation-emulator-preparation-boundary.test.mjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-browser-reservation-r01'
  $emulatorHost = '127.0.0.1:8104'
  $ports = @(8104, 4424, 9150, 8285)
}
if ($RulesAffectedKeys) {
  $node = 'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
  $project = 'demo-pal-rules-affected-keys'
  $config = Join-Path $repo 'firebase.rules-affected-keys-emulator.json'
  $testFile = Join-Path $repo 'tests\security-emulator\rules-affected-keys.emulator.test.mjs'
  $classifier = Join-Path $repo 'tools\rules-affected-keys-phase-classifier.js'
  $staticBoundary = Join-Path $repo 'tests\rules-affected-keys-runner-boundary.test.mjs'
  $runLockHelper = Join-Path $repo 'tools\rules-affected-keys-run-lock.ps1'
  $depsManifest = Join-Path $repo 'tests\security-emulator\package.json'
  $depsLock = Join-Path $repo 'tests\security-emulator\pnpm-lock.yaml'
  $depsPreflight = Join-Path $repo 'tools\rules-affected-keys-client-preflight.cjs'
  $tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-rules-affected-keys-r01'
  $emulatorHost = '127.0.0.1:8093'
  $ports = @(8093, 4413, 9150, 8285)
}
$runLockPath = 'C:\Users\JVPAN\AppData\Local\Temp\pal-rules-affected-keys-r01.lock'
$tempZip = Join-Path $tempRoot 'microsoft-jdk-21.0.12.1.zip'
$tempDeps = Join-Path $tempRoot 'deps'
$tempStore = Join-Path $tempRoot 'pnpm-store'
$browserReservationSideChannel = Join-Path $tempRoot 'browser-reservation-progress.log'
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Hash-Of([string]$path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() }
function Require-Absent([string]$path) {
  if ((Test-Path -LiteralPath $path) -or ((Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue) -ne $null)) { throw 'PATH_PRESENT' }
}
function Require-OwnedFile([string]$path, [long]$length, [string]$hash) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or $item.Length -ne $length) { throw 'FILE_PROVENANCE' }
  if ((& $aclCommand -LiteralPath $path).Owner -ne $owner -or (Hash-Of $path) -ne $hash) { throw 'FILE_PROVENANCE' }
}
function Require-BoundedChildFile([string]$path, [string]$parent, [long]$maximum) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or
      $item.Directory.FullName -ne $parent -or $item.Length -gt $maximum) { throw 'BOUNDED_FILE_INVALID' }
  try { $fileOwnerSid = (& $aclCommand -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
  catch { throw 'BOUNDED_FILE_INVALID' }
  if ($fileOwnerSid -ne $currentSid) { throw 'BOUNDED_FILE_INVALID' }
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
    '^(RUN_ENV_FIXED|SIDE_CHANNEL_CREATE|SIDE_CHANNEL_VALIDATE|SIDE_CHANNEL_ENV)$' { 'PROVENANCE'; break }
    '^(DEPENDENCY_INSTALL|DEPENDENCY_PREFLIGHT|DEPENDENCY_OUTPUT)$' { 'DEPENDENCY'; break }
    '^COMMAND_PREP$' { 'PROVENANCE'; break }
    '^PROCESS_START_FAILED$' { 'PROCESS_START'; break }
    '^PROCESS_TIMEOUT$' { 'PROCESS_TIMEOUT'; break }
    '^STREAM_DRAIN_FAILED$' { 'STREAM_DRAIN'; break }
    '^(CLASSIFIER_FAILED|CLASSIFIER_TEST_FAILED|BOUNDED_FILE_INVALID)$' { 'CLASSIFIER'; break }
    '^FACTOR_MATRIX_FAILED$' { 'FACTOR_MATRIX'; break }
    '^RECOVERY_DELIVERY_MATRIX_FAILED$' { 'RECOVERY_DELIVERY_MATRIX'; break }
    '^SMS_CALLBACK_MATRIX_FAILED$' { 'SMS_CALLBACK_MATRIX'; break }
    '^SMS_BROWSER_RESERVATION_MATRIX_FAILED$' { 'SMS_BROWSER_RESERVATION_MATRIX'; break }
    '^SMS_RESERVATION_MATRIX_FAILED$' { 'SMS_RESERVATION_MATRIX'; break }
    '^RULES_AFFECTED_KEYS_MATRIX_FAILED$' { 'RULES_AFFECTED_KEYS_MATRIX'; break }
    '^(EXECUTOR_REQUIRED|RUN_LOCK_HELD|RUN_LOCK_ACQUIRE_FAILED)$' { 'RUN_LOCK'; break }
    '^(RUN_LOCK_NOT_OWNED|RUN_LOCK_RELEASE_FAILED)$' { 'CLEANUP'; break }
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
function New-ExactMarkerFile([string]$path, [string]$parent, [string]$token = 'SIDE_CHANNEL_CREATE', [scriptblock]$creator = { param($p) [IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None) }) {
  try {
    $resolvedPath = [IO.Path]::GetFullPath($path)
    $resolvedParent = [IO.Path]::GetFullPath($parent).TrimEnd('\') + '\'
    if (-not $resolvedPath.StartsWith($resolvedParent,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $path)) { throw 'invalid-marker-path' }
    $stream = & $creator $path
    try { $stream.Dispose() } catch { throw 'marker-close-failed' }
    return $true
  } catch { throw $token }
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
function Invoke-BoundedJdkDownload([string]$uri, [string]$destination, [int]$timeoutSeconds,
  [scriptblock]$provider = { param($u,$d,$t) & $webRequestCommand -Uri $u -OutFile $d -TimeoutSec $t -ErrorAction Stop }) {
  if ($uri -ne 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' -or
      $timeoutSeconds -ne 180 -or [string]::IsNullOrWhiteSpace($destination)) { throw 'JDK_DOWNLOAD_FAILED' }
  try { $null = & $provider $uri $destination $timeoutSeconds }
  catch { throw 'JDK_DOWNLOAD_FAILED' }
}
function Require-QInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-package9-recovery-delivery') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8091') { throw 'RUN_ENV_FIXED' }
  $inheritedConfig = [Environment]::GetEnvironmentVariable('FIREBASE_CONFIG','Process')
  if (-not [string]::IsNullOrEmpty($inheritedConfig)) {
    try { $parsed = $inheritedConfig | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'RUN_ENV_FIXED' }
    if ($null -ne $parsed.projectId -and $parsed.projectId -ne 'demo-pal-package9-recovery-delivery') { throw 'RUN_ENV_FIXED' }
  }
}
function Require-SmsCallbackInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-package9-sms-callback') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8102') { throw 'RUN_ENV_FIXED' }
  $inheritedConfig = [Environment]::GetEnvironmentVariable('FIREBASE_CONFIG','Process')
  if (-not [string]::IsNullOrEmpty($inheritedConfig)) {
    try { $parsed = $inheritedConfig | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'RUN_ENV_FIXED' }
    if ($null -ne $parsed.projectId -and $parsed.projectId -ne 'demo-pal-package9-sms-callback') { throw 'RUN_ENV_FIXED' }
  }
}
function Require-SmsReservationInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-package9-sms-reservation') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8103') { throw 'RUN_ENV_FIXED' }
  $inheritedConfig = [Environment]::GetEnvironmentVariable('FIREBASE_CONFIG','Process')
  if (-not [string]::IsNullOrEmpty($inheritedConfig)) {
    try { $parsed = $inheritedConfig | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'RUN_ENV_FIXED' }
    if ($null -ne $parsed.projectId -and $parsed.projectId -ne 'demo-pal-package9-sms-reservation') { throw 'RUN_ENV_FIXED' }
  }
}
function Require-SmsBrowserReservationInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-package9-sms-browser-reservation') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8104') { throw 'RUN_ENV_FIXED' }
}
function Require-RulesAffectedKeysInheritedEnvironment {
  foreach ($name in @('GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID')) {
    $value = [Environment]::GetEnvironmentVariable($name,'Process')
    if (-not [string]::IsNullOrEmpty($value) -and $value -ne 'demo-pal-rules-affected-keys') { throw 'RUN_ENV_FIXED' }
  }
  $inheritedHost = [Environment]::GetEnvironmentVariable('FIRESTORE_EMULATOR_HOST','Process')
  if (-not [string]::IsNullOrEmpty($inheritedHost) -and $inheritedHost -ne '127.0.0.1:8093') { throw 'RUN_ENV_FIXED' }
  $inheritedConfig = [Environment]::GetEnvironmentVariable('FIREBASE_CONFIG','Process')
  if (-not [string]::IsNullOrEmpty($inheritedConfig)) {
    try { $parsed = $inheritedConfig | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'RUN_ENV_FIXED' }
    if ($null -ne $parsed.projectId -and $parsed.projectId -ne 'demo-pal-rules-affected-keys') { throw 'RUN_ENV_FIXED' }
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
  try { (& $aclCommand -LiteralPath $path -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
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
    $acl = & $aclCommand -LiteralPath $path -ErrorAction Stop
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
    $acl = & $aclCommand -LiteralPath $path -ErrorAction Stop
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
  if ($record -match '^PHASE=(PASS|SOURCE_LOAD_WARNING|MALFORMED_EVIDENCE|MATRIX_INCOMPLETE|TAP_SUMMARY_MISSING|CHILD_NONZERO|ROW_FACTOR_CAS_FAILED|ROW_FACTOR_DRIFT_FAILED|ROW_RECOVERY_FAILED|MULTIPLE_ROWS_FAILED|ROW_UNDETERMINED|Q_SOURCE_LOAD_WARNING|Q_MALFORMED_EVIDENCE|Q_MATRIX_INCOMPLETE|Q_CHILD_NONZERO|Q_ROW_FAILED|Q_SKIPPED|SAME_KEY_FAILED|QUOTA_FAILED|UID_NAMESPACE_FAILED|REFUND_RACE_FAILED|CALLBACK_FIRST_FAILED|RESPONSE_FIRST_FAILED|REPLAY_DISABLED_FAILED|LOST_RESULT_FAILED|MISMATCH_FAILED|MANIFEST_FAILED);COMPLETE=[01];VALID=[01]$') { return $Matches[1] }
  'PHASE_UNDETERMINED'
}
function Get-BrowserReservationClassifierRecord([string]$record) {
  if ($record -notmatch '^PHASE=(PASS|NONZERO|INVALID);COMPLETE=([01]);VALID=([01]);REASON=(PASS|INPUT_INVALID|EVIDENCE_INVALID|DIAGNOSTIC_SEQUENCE_INVALID|PHASE_SEQUENCE_INVALID|TAP_SUMMARY_INVALID|COMPLETION_INVALID|CHILD_NONZERO)$') { return $null }
  $phase = $Matches[1]; $complete = [int]$Matches[2]; $valid = [int]$Matches[3]; $reason = $Matches[4]
  $consistent = ($phase -eq 'PASS' -and $complete -eq 1 -and $valid -eq 1 -and $reason -eq 'PASS') -or
    ($phase -eq 'NONZERO' -and $complete -eq 1 -and $valid -eq 1 -and $reason -eq 'CHILD_NONZERO') -or
    ($phase -eq 'INVALID' -and $complete -eq 0 -and $valid -eq 0 -and $reason -in @('INPUT_INVALID','EVIDENCE_INVALID','DIAGNOSTIC_SEQUENCE_INVALID','PHASE_SEQUENCE_INVALID','TAP_SUMMARY_INVALID','COMPLETION_INVALID'))
  if (-not $consistent) { return $null }
  [pscustomobject]@{ Phase=$phase; Complete=$complete; Valid=$valid; Reason=$reason }
}
function Get-RulesAffectedKeysClassifierRecord([string]$record) {
  if ($record -notmatch '^PHASE=(PASS|CHILD_NONZERO|MATRIX_FAILED|INVALID);COMPLETE=([01]);VALID=([01]);FAILED=(NONE|UNKNOWN|[1-8](?:,[1-8]){0,7});POSITIVE=(NONE|UNKNOWN|(?:[1-9]|1[0-9]|2[0-4])(?:,(?:[1-9]|1[0-9]|2[0-4])){0,23});SETUP=(UNKNOWN|NONE|MODULE_GUARD_PASS|BEFORE_HOOK_ENTERED|MAIN_INITIALIZED|MAIN_SEEDED|EMPLOYEE_LINK_INITIALIZED|EMPLOYEE_LINK_SEEDED|BEFORE_HOOK_COMPLETE|AFTER_HOOK_ENTERED|AFTER_HOOK_COMPLETE);CLEANUP=([01]);RUN_DIAGNOSTIC=(NONE|EXPRESSION_BUDGET|DOCUMENT_ACCESS_ERROR|MISSING_FIELD|ORDINARY_DENIAL|UNCLASSIFIED)$') { return $null }
  $phase=$Matches[1]; $complete=[int]$Matches[2]; $valid=[int]$Matches[3]; $failed=$Matches[4]; $positive=$Matches[5]; $setup=$Matches[6]; $cleanup=[int]$Matches[7]; $diagnostic=$Matches[8]
  if ($positive -notin @('NONE','UNKNOWN')) {
    $positiveItems = @($positive -split ',' | ForEach-Object { [int]$_ })
    for ($index = 0; $index -lt $positiveItems.Count; $index++) {
      if ($positiveItems[$index] -lt 1 -or $positiveItems[$index] -gt 24 -or
          ($index -gt 0 -and $positiveItems[$index] -le $positiveItems[$index - 1])) { return $null }
    }
  }
  $allPositive = '1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24'
  $consistent = ($phase -eq 'PASS' -and $complete -eq 1 -and $valid -eq 1 -and $failed -eq 'NONE' -and $positive -eq $allPositive -and $setup -eq 'BEFORE_HOOK_COMPLETE' -and $cleanup -eq 1 -and $diagnostic -eq 'NONE') -or
    ($phase -eq 'CHILD_NONZERO' -and $complete -eq 1 -and $valid -eq 1 -and $failed -eq 'NONE' -and $positive -eq $allPositive -and $setup -eq 'BEFORE_HOOK_COMPLETE' -and $cleanup -eq 1 -and $diagnostic -ne 'NONE') -or
    ($phase -eq 'MATRIX_FAILED' -and $complete -eq 0 -and $valid -eq 1 -and $failed -ne 'UNKNOWN' -and $positive -ne 'UNKNOWN' -and $setup -ne 'UNKNOWN' -and $diagnostic -ne 'NONE') -or
    ($phase -eq 'INVALID' -and $complete -eq 0 -and $valid -eq 0 -and $failed -eq 'UNKNOWN' -and $positive -eq 'UNKNOWN' -and $setup -eq 'UNKNOWN' -and $cleanup -eq 0 -and $diagnostic -eq 'UNCLASSIFIED')
  if (-not $consistent) { return $null }
  [pscustomobject]@{ Phase=$phase; Complete=$complete; Valid=$valid; Failed=$failed; Positive=$positive; Setup=$setup; Cleanup=$cleanup; Diagnostic=$diagnostic }
}
function Get-BrowserReservationSideDiagnostic([string]$path, [string]$parent) {
  try {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    $resolvedPath = [IO.Path]::GetFullPath($path); $resolvedParent = [IO.Path]::GetFullPath($parent)
    $ownerSid = (& $aclCommand -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ine $resolvedPath -or $item.Directory.FullName -ine $resolvedParent -or $item.Length -gt 4096 -or $ownerSid -ne $currentSid) { throw 'SIDE_CHANNEL_SHAPE' }
    $text = [IO.File]::ReadAllText($path)
  }
  catch { throw 'SIDE_CHANNEL_READ_FAILED' }
  if ($text.Length -eq 0) { return 'EMPTY' }
  if ($text.Contains("`r") -or $text.Contains("`0")) { return 'INVALID_CONTROL' }
  $rows = @($text -split "`n" | Where-Object { $_ -ne '' })
  $allowed = @('PROCESS_BOOTSTRAP_ENTERED','FIXTURE_BODY_ENTERED','BEFORE_COMPOSITION_IMPORT','AFTER_COMPOSITION_IMPORT','BEFORE_FIREBASE_ADMIN_RESOLVE','AFTER_FIREBASE_ADMIN_RESOLVE','BEFORE_FIREBASE_ADMIN_REQUIRE','AFTER_FIREBASE_ADMIN_REQUIRE','BEFORE_PREPARED_STORE_REQUIRE','AFTER_PREPARED_STORE_REQUIRE','BEFORE_TRUSTED_ADAPTER_REQUIRE','AFTER_TRUSTED_ADAPTER_REQUIRE','MODULE_LOADED','BEFORE_HOOK_ENTERED','BEFORE_HOOK_EXITED','TEST_CONCURRENT_ENTERED','TEST_CONCURRENT_PREPARE_ENTERED','TEST_CONCURRENT_PREPARE_EXITED','TEST_CONCURRENT_RESULT_ASSERTED','TEST_CONCURRENT_IDENTITY_ASSERTED','TEST_CONCURRENT_USAGE_READ_ENTERED','TEST_CONCURRENT_USAGE_READ_EXITED','TEST_CONCURRENT_USAGE_EXISTS_ASSERTED','TEST_CONCURRENT_USAGE_SHAPE_ASSERTED','TEST_CONCURRENT_USAGE_ASSERTED','TEST_CONCURRENT_EXITED','TEST_QUEUED_ENTERED','QUEUED_CANCEL_ENTERED','QUEUED_CANCEL_FIRST_HELD','QUEUED_CANCEL_SECOND_QUEUED','QUEUED_CANCEL_ABORTED','QUEUED_CANCEL_REJECTED','QUEUED_CANCEL_DRAINED','QUEUED_CANCEL_EXITED','POST_GRANT_ABORT_ENTERED','POST_GRANT_ABORT_EXITED','TEST_QUEUED_EXITED','TEST_RECOVERY_ENTERED','AMBIGUOUS_OBSERVE_ENTERED','AMBIGUOUS_OBSERVE_EXITED','ACTOR_DRIFT_ENTERED','ACTOR_DRIFT_PREPARE_HELD','ACTOR_DRIFT_ACTOR_CHANGED','ACTOR_DRIFT_REJECTED','ACTOR_DRIFT_LOCK_DRAINED','ACTOR_DRIFT_STATE_ASSERTED','ACTOR_DRIFT_ROWS_ASSERTED','ACTOR_DRIFT_EXITED','RELEASE_RECOVERY_ENTERED','RELEASE_RECOVERY_EXITED','EVIDENCE_ENTERED','EVIDENCE_EXITED','TEST_RECOVERY_EXITED','AFTER_HOOK_ENTERED','AFTER_HOOK_EXITED')
  if ($rows.Count -eq 0) { return 'EMPTY' }
  if ($rows.Count -gt $allowed.Count) { return 'INVALID_TOO_MANY' }
  foreach ($index in 0..($rows.Count - 1)) {
    if ($rows[$index] -notmatch '^P9_BROWSER_RESERVATION_DIAG=([A-Z_]+)$') { return 'INVALID_GRAMMAR' }
    $observed = $Matches[1]
    $observedIndex = [Array]::IndexOf($allowed,$observed)
    if ($observedIndex -lt 0) { return 'INVALID_UNKNOWN' }
    if ($observedIndex -lt $index) { return 'INVALID_DUPLICATE_OR_REWIND' }
    if ($observedIndex -gt $index) { return "INVALID_GAP_EXPECTED_$($allowed[$index])_OBSERVED_$observed" }
  }
  "VALID_$($allowed[$rows.Count - 1])"
}
function Get-FixedBrowserReservationSideState([string]$path, [string]$parent) {
  try { $state = Get-BrowserReservationSideDiagnostic $path $parent }
  catch { $state = 'READ_FAILED' }
  if ($state -notmatch '^(EMPTY|READ_FAILED|INVALID_(CONTROL|TOO_MANY|GRAMMAR|UNKNOWN|DUPLICATE_OR_REWIND)|INVALID_GAP_EXPECTED_[A-Z_]+_OBSERVED_[A-Z_]+|VALID_[A-Z_]+)$') { return 'READ_FAILED' }
  $state
}
function Resolve-BrowserReservationSidePhase([string]$state, [string]$mode) {
  if ($mode -notin @('EXIT','TIMEOUT')) { return 'PHASE_UNDETERMINED' }
  if ($state -match '^VALID_([A-Z_]+)$') { return "$($mode)_DIAG_$($Matches[1])" }
  'PHASE_UNDETERMINED'
}
function Assert-BrowserReservationSideState([string]$path, [string]$parent, [string]$expected) {
  try { $state = Get-BrowserReservationSideDiagnostic $path $parent }
  catch { if ($_.Exception.Message -eq 'SIDE_CHANNEL_READ_FAILED') { $state = 'READ_FAILED' } else { throw } }
  if ($state -ne $expected) { throw 'SIDE_CHANNEL_CLASSIFICATION_FAILED' }
}
function Test-BrowserReservationSideShape([object]$item, [string]$literal, [string]$parent, [long]$maximum) {
  $null -ne $item -and -not $item.PSIsContainer -and $item.LinkType -eq $null -and
    $item.FullName -eq $literal -and $item.Directory.FullName -eq $parent -and
    $item.Length -le $maximum -and $item.Owner -eq $owner
}
function Resolve-BrowserReservationTimeoutPhase([string]$current, [string]$partialRecord) {
  if ($current -ne 'PHASE_UNDETERMINED') { return $current }
  if ($partialRecord -match '^PARTIAL_DIAG=(MODULE_LOADED|BEFORE_HOOK_ENTERED|BEFORE_HOOK_EXITED|TEST_CONCURRENT_ENTERED|TEST_CONCURRENT_EXITED|TEST_QUEUED_ENTERED|QUEUED_CANCEL_ENTERED|QUEUED_CANCEL_EXITED|POST_GRANT_ABORT_ENTERED|POST_GRANT_ABORT_EXITED|TEST_QUEUED_EXITED|TEST_RECOVERY_ENTERED|AMBIGUOUS_OBSERVE_ENTERED|AMBIGUOUS_OBSERVE_EXITED|ACTOR_DRIFT_ENTERED|ACTOR_DRIFT_PREPARE_HELD|ACTOR_DRIFT_ACTOR_CHANGED|ACTOR_DRIFT_REJECTED|ACTOR_DRIFT_LOCK_DRAINED|ACTOR_DRIFT_STATE_ASSERTED|ACTOR_DRIFT_ROWS_ASSERTED|ACTOR_DRIFT_EXITED|RELEASE_RECOVERY_ENTERED|RELEASE_RECOVERY_EXITED|EVIDENCE_ENTERED|EVIDENCE_EXITED|TEST_RECOVERY_EXITED|AFTER_HOOK_ENTERED|AFTER_HOOK_EXITED|UNDETERMINED);PARTIAL_PHASE=(GUARD|INITIALIZED|CONCURRENT|QUEUED_CANCEL|POST_GRANT_ABORT|AMBIGUOUS_OBSERVE|ACTOR_DRIFT|RELEASE_FAILURE|ROWS|MANIFEST|CLEANUP|UNDETERMINED)$') {
    if ($Matches[1] -ne 'UNDETERMINED') { return "TIMEOUT_DIAG_$($Matches[1])" }
    if ($Matches[2] -ne 'UNDETERMINED') { return "TIMEOUT_AFTER_$($Matches[2])" }
  }
  $current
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
    Parent=$root.Parent; Owner=(& $aclCommand -LiteralPath $path).Owner }
  if (-not (Test-SafeRootShape $shape $path $expectedParent $owner)) { throw 'CLEANUP_REFUSED' }
  Remove-Item -LiteralPath $path -Recurse -Force
  Require-Absent $path
}
function Remove-ExactArtifacts {
  $expectedParent = 'C:\Users\JVPAN\AppData\Local\Temp'
  if (Test-Path -LiteralPath $tempZip) {
    $zip = Get-Item -LiteralPath $tempZip -Force
    if ($zip.PSIsContainer -or $zip.LinkType -ne $null -or $zip.FullName -ne $tempZip -or
        $zip.Directory.FullName -ne $tempRoot -or (& $aclCommand -LiteralPath $tempZip).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin @($currentSid,'S-1-5-18','S-1-5-32-544')) { throw 'CLEANUP_REFUSED' }
    Remove-Item -LiteralPath $tempZip -Force
  }
  if (Test-Path -LiteralPath $tempRoot) {
    foreach ($name in @('firebase-debug.log','firestore-debug.log','firebase-stdout.log',
      'firebase-stderr.log','classifier.log','classifier-error.log','browser-reservation-progress.log')) {
      $candidate = Join-Path $tempRoot $name
      if (Test-Path -LiteralPath $candidate) { Require-BoundedChildFile $candidate $tempRoot 2097152 }
    }
    Remove-ValidatedRoot $tempRoot $expectedParent
  }
  Require-Absent $tempZip; Require-Absent $tempRoot
  foreach ($path in @('firebase-debug.log','firestore-debug.log','firebase-stdout.log',
    'firebase-stderr.log','classifier.log','classifier-error.log','browser-reservation-progress.log')) { Require-Absent (Join-Path $tempRoot $path) }
}

if ($AclFailureSelfTest) {
  $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-runner-acl-failure-a28b44b'
  if ($RecoveryDelivery) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-recovery-delivery-runner-acl-failure-r01' }
  if ($SmsCallback) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-callback-runner-acl-failure-r01' }
  if ($SmsReservation) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-reservation-runner-acl-failure-r01' }
  if ($SmsBrowserReservation) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-browser-reservation-runner-acl-failure-r01' }
  if ($RulesAffectedKeys) { $partialRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-rules-affected-keys-runner-acl-failure-r01' }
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
    if ($RulesAffectedKeys) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_ACL_FAILURE_SELFTEST_FAIL' }
    elseif ($SmsBrowserReservation) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_ACL_FAILURE_SELFTEST_FAIL' }
    elseif ($SmsReservation) { Write-Output 'PACKAGE9_SMS_RESERVATION_ACL_FAILURE_SELFTEST_FAIL' }
    elseif ($SmsCallback) { Write-Output 'PACKAGE9_SMS_CALLBACK_ACL_FAILURE_SELFTEST_FAIL' }
    elseif ($RecoveryDelivery) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_ACL_FAILURE_SELFTEST_FAIL' }
    else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_ACL_FAILURE_SELFTEST_FAIL' }
    exit 1
  }
  if ($RulesAffectedKeys) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_ACL_FAILURE_SELFTEST_PASS' }
  elseif ($SmsBrowserReservation) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_ACL_FAILURE_SELFTEST_PASS' }
  elseif ($SmsReservation) { Write-Output 'PACKAGE9_SMS_RESERVATION_ACL_FAILURE_SELFTEST_PASS' }
  elseif ($SmsCallback) { Write-Output 'PACKAGE9_SMS_CALLBACK_ACL_FAILURE_SELFTEST_PASS' }
  elseif ($RecoveryDelivery) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_ACL_FAILURE_SELFTEST_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_ACL_FAILURE_SELFTEST_PASS' }
  exit 0
}

if ($SelfTest) {
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-factor-runner-selftest-a28b44b'
  if ($RecoveryDelivery) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-recovery-delivery-runner-selftest-r01' }
  if ($SmsCallback) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-callback-runner-selftest-r01' }
  if ($SmsReservation) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-reservation-runner-selftest-r01' }
  if ($SmsBrowserReservation) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package9-sms-browser-reservation-runner-selftest-r01' }
  if ($RulesAffectedKeys) { $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-rules-affected-keys-runner-selftest-r01' }
  $selfOut = Join-Path $selfRoot 'self-out.log'; $selfErr = Join-Path $selfRoot 'self-err.log'
  $timeoutOut = Join-Path $selfRoot 'timeout-out.log'; $timeoutErr = Join-Path $selfRoot 'timeout-err.log'
  $diagOut = Join-Path $selfRoot 'diag-out.log'; $diagErr = Join-Path $selfRoot 'diag-err.log'; $diagClassOut = Join-Path $selfRoot 'diag-classifier.log'; $diagClassErr = Join-Path $selfRoot 'diag-classifier-error.log'; $diagSide = Join-Path $selfRoot 'browser-reservation-progress.log'
  $normalOut = Join-Path $selfRoot 'normal-exit-out.log'; $normalErr = Join-Path $selfRoot 'normal-exit-err.log'; $normalSide = Join-Path $selfRoot 'normal-exit-progress.log'
  $sidePaths = @()
  $selfCreated = $false; $selfFailed = $false; $selfDiagStage = 'START'
  try {
    $selfDiagStage = 'WORKSPACE'
    Require-Absent $selfRoot
    Initialize-SecureWorkspace $selfRoot ([ref]$selfCreated)
    $result = Invoke-Bounded $node @('-e',"process.stdout.write('PAL FACTOR RUNNER SELF TEST')") $selfRoot $selfOut $selfErr 5000
    if ($result.ExitCode -ne 0 -or
        (Get-Content -LiteralPath $selfOut -Raw) -ne 'PAL FACTOR RUNNER SELF TEST' -or
        (Get-Item -LiteralPath $selfErr).Length -ne 0) { throw 'SELF_TEST_PROCESS' }
    $selfDiagStage = 'PROCESS'
    try { Invoke-BoundedJdkDownload 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' (Join-Path $selfRoot 'never-created.zip') 180 { param($u,$d,$t) throw 'SENSITIVE_DOWNLOAD_FAILURE' }; throw 'SELF_TEST_DOWNLOAD_ACCEPTED' }
    catch { if ($_.Exception.Message -ne 'JDK_DOWNLOAD_FAILED') { throw 'SELF_TEST_DOWNLOAD_FIXED' } }
    $timedOut = $false
    try {
      $script = "const {spawn}=require('child_process');spawn(process.execPath,['-e','setInterval(()=>{},1000)']);setInterval(()=>{},1000)"
      $null = Invoke-Bounded $node @('-e',$script) $selfRoot $timeoutOut $timeoutErr 500
    } catch { if ($_.Exception.Message -eq 'PROCESS_TIMEOUT') { $timedOut = $true } else { throw } }
    if (-not $timedOut) { throw 'SELF_TEST_TIMEOUT' }
    if ($SmsBrowserReservation) {
      $selfDiagStage = 'SIDE_CREATE'
      $diagTimedOut = $false
      New-ExactMarkerFile $diagSide $selfRoot 'SIDE_CHANNEL_CREATE' | Out-Null
      $selfDiagStage = 'SIDE_VALIDATE'
      try {
        $diagItem = Get-Item -LiteralPath $diagSide -Force -ErrorAction Stop
        if ($diagItem.PSIsContainer -or $diagItem.LinkType -ne $null) { throw 'SHAPE' }
        if ($diagItem.FullName -ne $diagSide -or $diagItem.Directory.FullName -ne $selfRoot) { throw 'PATH' }
        if ($diagItem.Length -gt 4096) { throw 'SIZE' }
        if ((& $aclCommand -LiteralPath $diagSide).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $currentSid) { throw 'OWNER' }
      } catch {
        $selfDiagStage = switch ($_.Exception.Message) { 'SHAPE' { 'SIDE_VALIDATE_SHAPE' } 'PATH' { 'SIDE_VALIDATE_PATH' } 'SIZE' { 'SIDE_VALIDATE_SIZE' } 'OWNER' { 'SIDE_VALIDATE_OWNER' } default { 'SIDE_VALIDATE_READ' } }
        throw 'SIDE_CHANNEL_VALIDATE'
      }
      $selfDiagStage = 'SIDE_ENV'
      try { Set-Item -LiteralPath 'Env:PAL_P9_BROWSER_RESERVATION_DIAG_FILE' -Value $diagSide -ErrorAction Stop } catch { throw 'SIDE_CHANNEL_ENV' }
      $selfDiagStage = 'SIDE_CHILD'
      try { $diagScript = "const fs=require('fs');const p=process.env.PAL_P9_BROWSER_RESERVATION_DIAG_FILE;for(const s of ['FIXTURE_BODY_ENTERED','BEFORE_COMPOSITION_IMPORT','AFTER_COMPOSITION_IMPORT','BEFORE_FIREBASE_ADMIN_RESOLVE','AFTER_FIREBASE_ADMIN_RESOLVE','BEFORE_FIREBASE_ADMIN_REQUIRE','AFTER_FIREBASE_ADMIN_REQUIRE','BEFORE_PREPARED_STORE_REQUIRE','AFTER_PREPARED_STORE_REQUIRE','BEFORE_TRUSTED_ADAPTER_REQUIRE','AFTER_TRUSTED_ADAPTER_REQUIRE','MODULE_LOADED','BEFORE_HOOK_ENTERED','BEFORE_HOOK_EXITED','TEST_CONCURRENT_ENTERED','TEST_CONCURRENT_PREPARE_ENTERED','TEST_CONCURRENT_PREPARE_EXITED','TEST_CONCURRENT_RESULT_ASSERTED','TEST_CONCURRENT_IDENTITY_ASSERTED','TEST_CONCURRENT_USAGE_READ_ENTERED','TEST_CONCURRENT_USAGE_READ_EXITED','TEST_CONCURRENT_USAGE_EXISTS_ASSERTED','TEST_CONCURRENT_USAGE_SHAPE_ASSERTED','TEST_CONCURRENT_USAGE_ASSERTED','TEST_CONCURRENT_EXITED','TEST_QUEUED_ENTERED','QUEUED_CANCEL_ENTERED','QUEUED_CANCEL_FIRST_HELD','QUEUED_CANCEL_SECOND_QUEUED','QUEUED_CANCEL_ABORTED','QUEUED_CANCEL_REJECTED','QUEUED_CANCEL_DRAINED','QUEUED_CANCEL_EXITED','POST_GRANT_ABORT_ENTERED','POST_GRANT_ABORT_EXITED','TEST_QUEUED_EXITED','TEST_RECOVERY_ENTERED','AMBIGUOUS_OBSERVE_ENTERED','AMBIGUOUS_OBSERVE_EXITED','ACTOR_DRIFT_ENTERED','ACTOR_DRIFT_PREPARE_HELD','ACTOR_DRIFT_ACTOR_CHANGED','ACTOR_DRIFT_REJECTED','ACTOR_DRIFT_LOCK_DRAINED','ACTOR_DRIFT_STATE_ASSERTED','ACTOR_DRIFT_ROWS_ASSERTED','ACTOR_DRIFT_EXITED','RELEASE_RECOVERY_ENTERED','RELEASE_RECOVERY_EXITED','EVIDENCE_ENTERED','EVIDENCE_EXITED','TEST_RECOVERY_EXITED','AFTER_HOOK_ENTERED','AFTER_HOOK_EXITED'])fs.appendFileSync(p,'P9_BROWSER_RESERVATION_DIAG=' + s + '\n');setInterval(()=>{},1000)"; $diagResult = Invoke-Bounded $node @('--import',$browserReservationBootstrapImport,'-e',$diagScript) $selfRoot $diagOut $diagErr 5000; if ($diagResult.ExitCode -ne 0) { $diagTimedOut = $true } } catch { if ($_.Exception.Message -eq 'PROCESS_TIMEOUT') { $diagTimedOut = $true } else { throw } }
      if (-not $diagTimedOut) { throw 'SELF_TEST_DIAGNOSTIC_TIMEOUT' }
      if ([IO.File]::ReadAllText($diagOut) -ne '') { throw 'SELF_TEST_DIAGNOSTIC_STDOUT' }
      $selfDiagStage = 'SIDE_STATE'
      $sideStage = Get-FixedBrowserReservationSideState $diagSide $selfRoot
      if ($sideStage -ne 'VALID_AFTER_HOOK_EXITED') { $selfDiagStage = "SIDE_STATE_$sideStage"; throw 'SELF_TEST_DIAGNOSTIC_SIDE' }
      if ((Resolve-BrowserReservationSidePhase $sideStage 'EXIT') -ne 'EXIT_DIAG_AFTER_HOOK_EXITED' -or
          (Resolve-BrowserReservationSidePhase $sideStage 'TIMEOUT') -ne 'TIMEOUT_DIAG_AFTER_HOOK_EXITED' -or
          (Resolve-BrowserReservationSidePhase $sideStage 'INVALID') -ne 'PHASE_UNDETERMINED' -or
          (Resolve-BrowserReservationSidePhase 'INVALID_GRAMMAR' 'EXIT') -ne 'PHASE_UNDETERMINED') { throw 'SELF_TEST_DIAGNOSTIC_SIDE_PHASE' }
      $selfDiagStage = 'SIDE_NORMAL_EXIT'
      New-ExactMarkerFile $normalSide $selfRoot 'SIDE_CHANNEL_CREATE' | Out-Null
      [IO.File]::AppendAllText($normalSide,"P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED`nP9_BROWSER_RESERVATION_DIAG=FIXTURE_BODY_ENTERED`n")
      $normalResult = Invoke-Bounded $node @('-e','process.exit(1)') $selfRoot $normalOut $normalErr 5000
      if ($normalResult.ExitCode -ne 1 -or (Get-Item -LiteralPath $normalOut).Length -ne 0 -or (Get-Item -LiteralPath $normalErr).Length -ne 0) { throw 'SELF_TEST_NORMAL_EXIT_PROCESS' }
      $normalState = Get-FixedBrowserReservationSideState $normalSide $selfRoot
      if ($normalState -ne 'VALID_FIXTURE_BODY_ENTERED' -or (Resolve-BrowserReservationSidePhase $normalState 'EXIT') -ne 'EXIT_DIAG_FIXTURE_BODY_ENTERED') { throw 'SELF_TEST_NORMAL_EXIT_SIDE' }
      $classifierRecords = @(
        'PHASE=PASS;COMPLETE=1;VALID=1;REASON=PASS',
        'PHASE=NONZERO;COMPLETE=1;VALID=1;REASON=CHILD_NONZERO',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=INPUT_INVALID',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=EVIDENCE_INVALID',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=DIAGNOSTIC_SEQUENCE_INVALID',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=PHASE_SEQUENCE_INVALID',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=TAP_SUMMARY_INVALID',
        'PHASE=INVALID;COMPLETE=0;VALID=0;REASON=COMPLETION_INVALID')
      foreach ($classifierRecord in $classifierRecords) { if ($null -eq (Get-BrowserReservationClassifierRecord $classifierRecord)) { throw 'SELF_TEST_CLASSIFIER_REASON' } }
      foreach ($classifierRecord in @('SENSITIVE employee@example.invalid','PHASE=INVALID;COMPLETE=1;VALID=0;REASON=EVIDENCE_INVALID','PHASE=PASS;COMPLETE=1;VALID=1;REASON=SECRET')) { if ($null -ne (Get-BrowserReservationClassifierRecord $classifierRecord)) { throw 'SELF_TEST_CLASSIFIER_REASON_ACCEPTED' } }
      $selfDiagStage = 'SIDE_CLASSIFIER'
      $diagClass = Invoke-Bounded $node @($classifier,'partial-side',$diagSide) $selfRoot $diagClassOut $diagClassErr 10000
      Require-BoundedChildFile $diagClassOut $selfRoot 256; Require-BoundedChildFile $diagClassErr $selfRoot 256
      if ($diagClass.ExitCode -ne 0 -or (Get-Item -LiteralPath $diagClassErr).Length -ne 0 -or
          (Get-Content -LiteralPath $diagClassOut -Raw).Trim() -ne 'PARTIAL_DIAG=AFTER_HOOK_EXITED;PARTIAL_PHASE=UNDETERMINED') { throw 'SELF_TEST_DIAGNOSTIC_CLASSIFIER' }
      if ((Resolve-BrowserReservationTimeoutPhase 'TIMEOUT_DIAG_QUEUED_CANCEL_ENTERED' '') -ne 'TIMEOUT_DIAG_QUEUED_CANCEL_ENTERED' -or
          (Resolve-BrowserReservationTimeoutPhase 'TIMEOUT_DIAG_QUEUED_CANCEL_ENTERED' 'CLASSIFIER_UNAVAILABLE') -ne 'TIMEOUT_DIAG_QUEUED_CANCEL_ENTERED') { throw 'SELF_TEST_DIAGNOSTIC_PRESERVE' }
      $sideBad = Join-Path $selfRoot 'side-bad.log'; $sideDuplicate = Join-Path $selfRoot 'side-duplicate.log'; $sideOrder = Join-Path $selfRoot 'side-order.log'; $sideLarge = Join-Path $selfRoot 'side-large.log'; $sideWrong = Join-Path $selfRoot 'side-wrong.log'; $sideLink = Join-Path $selfRoot 'side-link.log'; $sideControl = Join-Path $selfRoot 'side-control.log'; $sideUnknown = Join-Path $selfRoot 'side-unknown.log'; $sideTooMany = Join-Path $selfRoot 'side-too-many.log'
      $sideCreateFailure = Join-Path $selfRoot 'side-create-failure.log'
      $sidePaths = @($sideBad,$sideDuplicate,$sideOrder,$sideLarge,$sideWrong,$sideLink,$sideControl,$sideUnknown,$sideTooMany,$sideCreateFailure)
      try { New-ExactMarkerFile $sideCreateFailure $selfRoot 'SIDE_CHANNEL_CREATE' { param($p) throw 'SENSITIVE_CREATE_FAILURE' } | Out-Null; throw 'SELF_TEST_SIDE_CREATE' } catch { if ($_.Exception.Message -ne 'SIDE_CHANNEL_CREATE') { throw 'SELF_TEST_SIDE_CREATE' } }
      if (Test-Path -LiteralPath $sideCreateFailure) { throw 'SELF_TEST_SIDE_CREATE_PATH' }
      Set-Content -LiteralPath $sideBad -Value 'SECRET' -NoNewline
      Set-Content -LiteralPath $sideDuplicate -Value "P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED`nP9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED`n" -NoNewline
      Set-Content -LiteralPath $sideOrder -Value "P9_BROWSER_RESERVATION_DIAG=BEFORE_HOOK_ENTERED`n" -NoNewline
      Set-Content -LiteralPath $sideLarge -Value ('x' * 5000) -NoNewline
      Set-Content -LiteralPath $sideWrong -Value "P9_BROWSER_RESERVATION_DIAG=MODULE_LOADED`n" -NoNewline
      Set-Content -LiteralPath $sideControl -Value "P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED`r`n" -NoNewline
      Set-Content -LiteralPath $sideUnknown -Value "P9_BROWSER_RESERVATION_DIAG=UNKNOWN_STAGE`n" -NoNewline
      Set-Content -LiteralPath $sideTooMany -Value ((1..64 | ForEach-Object { 'P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED' }) -join "`n") -NoNewline
      Assert-BrowserReservationSideState (Join-Path $selfRoot 'side-missing.log') $selfRoot 'READ_FAILED'
      Assert-BrowserReservationSideState $sideBad $selfRoot 'INVALID_GRAMMAR'
      Assert-BrowserReservationSideState $sideDuplicate $selfRoot 'INVALID_DUPLICATE_OR_REWIND'
      Assert-BrowserReservationSideState $sideOrder $selfRoot 'INVALID_GAP_EXPECTED_PROCESS_BOOTSTRAP_ENTERED_OBSERVED_BEFORE_HOOK_ENTERED'
      Assert-BrowserReservationSideState $sideLarge $selfRoot 'READ_FAILED'
      Assert-BrowserReservationSideState $sideWrong (Split-Path -Parent $selfRoot) 'READ_FAILED'
      Assert-BrowserReservationSideState $sideControl $selfRoot 'INVALID_CONTROL'
      Assert-BrowserReservationSideState $sideUnknown $selfRoot 'INVALID_UNKNOWN'
      Assert-BrowserReservationSideState $sideTooMany $selfRoot 'INVALID_TOO_MANY'
      try { New-ExactMarkerFile $diagSide $selfRoot 'SIDE_CHANNEL_CREATE' | Out-Null; throw 'SELF_TEST_SIDE_DUPLICATE' } catch { if ($_.Exception.Message -ne 'SIDE_CHANNEL_CREATE') { throw 'SELF_TEST_SIDE_DUPLICATE' } }
      $linkModel = [pscustomobject]@{ PSIsContainer=$false; LinkType='SymbolicLink'; FullName=$sideLink; Directory=[pscustomobject]@{ FullName=$selfRoot }; Length=1; Owner=$owner }
      $wrongOwnerModel = [pscustomobject]@{ PSIsContainer=$false; LinkType=$null; FullName=$sideBad; Directory=[pscustomobject]@{ FullName=$selfRoot }; Length=1; Owner='UNTRUSTED' }
      if (Test-BrowserReservationSideShape $linkModel $sideLink $selfRoot 4096) { throw 'SELF_TEST_SIDE_LINK' }
      if (Test-BrowserReservationSideShape $wrongOwnerModel $sideBad $selfRoot 4096) { throw 'SELF_TEST_SIDE_OWNER' }
    }
    $requiredSelfFiles = if ($RulesAffectedKeys) { @($selfOut,$selfErr,$timeoutOut,$timeoutErr) }
      else { @($selfOut,$selfErr,$timeoutOut,$timeoutErr,$diagOut,$diagErr,$diagClassOut,$diagClassErr,$diagSide,$normalOut,$normalErr,$normalSide) }
    foreach ($path in $requiredSelfFiles) {
      Require-BoundedChildFile $path $selfRoot 4096
    }
  } catch { $selfFailed = $true }
  finally {
    if ($selfCreated -and (Test-Path -LiteralPath $selfRoot)) {
      try { Remove-ValidatedRoot $selfRoot 'C:\Users\JVPAN\AppData\Local\Temp' } catch { $selfFailed = $true }
    }
  }
  if ($selfFailed -or (Test-Path -LiteralPath $selfRoot)) {
    if ($RulesAffectedKeys) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_RUNNER_SELFTEST_FAIL' }
    elseif ($SmsBrowserReservation) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_RUNNER_SELFTEST_FAIL' }
    elseif ($SmsReservation) { Write-Output 'PACKAGE9_SMS_RESERVATION_RUNNER_SELFTEST_FAIL' }
    elseif ($SmsCallback) { Write-Output 'PACKAGE9_SMS_CALLBACK_RUNNER_SELFTEST_FAIL' }
    elseif ($RecoveryDelivery) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_RUNNER_SELFTEST_FAIL' }
    else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_FAIL' }
    exit 1
  }
  if ($RulesAffectedKeys) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_RUNNER_SELFTEST_PASS' }
  elseif ($SmsBrowserReservation) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_RUNNER_SELFTEST_PASS' }
  elseif ($SmsReservation) { Write-Output 'PACKAGE9_SMS_RESERVATION_RUNNER_SELFTEST_PASS' }
  elseif ($SmsCallback) { Write-Output 'PACKAGE9_SMS_CALLBACK_RUNNER_SELFTEST_PASS' }
  elseif ($RecoveryDelivery) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_RUNNER_SELFTEST_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_RUNNER_SELFTEST_PASS' }
  exit 0
}

$stdout = Join-Path $tempRoot 'firebase-stdout.log'; $stderr = Join-Path $tempRoot 'firebase-stderr.log'
$classOut = Join-Path $tempRoot 'classifier.log'; $classErr = Join-Path $tempRoot 'classifier-error.log'
$runCode = 1; $lastStage = 'PROVENANCE'; $fixedReason = 'UNKNOWN'; $factorPhase = 'PHASE_UNDETERMINED'; $browserReservationSideState = 'UNAVAILABLE'; $browserReservationClassifierReason = 'UNAVAILABLE'
$emulatorExit = $null; $cleanupPassed = $false; $aclObject = $null; $aclReason = $null; $workspaceCreated = $false; $workspaceCreationAuthorized = $false
$runLock = $null; $runLockAcquired = $false; $rulesFailed = 'UNKNOWN'; $rulesPositive = 'UNKNOWN'; $rulesSetup = 'UNKNOWN'; $rulesFixtureCleanup = 0; $rulesRunDiagnostic = 'UNCLASSIFIED'
try {
  if ($RulesAffectedKeys) {
    $lastStage = 'RUN_LOCK'
    if ($Executor -cne 'CONTROL_ROOM') { throw 'EXECUTOR_REQUIRED' }
    Require-OwnedFile $runLockHelper 3176 '78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
    . $runLockHelper
    $runLock = New-RulesAffectedKeysRunLock $runLockPath 'C:\Users\JVPAN\AppData\Local\Temp'
    $runLockAcquired = $true
  }
  $lastStage = 'TEMP_ABSENCE'
  if ($RecoveryDelivery) { Require-QInheritedEnvironment }
  if ($SmsCallback) { Require-SmsCallbackInheritedEnvironment }
  if ($SmsReservation) { Require-SmsReservationInheritedEnvironment }
  if ($SmsBrowserReservation) { Require-SmsBrowserReservationInheritedEnvironment }
  if ($RulesAffectedKeys) { Require-RulesAffectedKeysInheritedEnvironment }
  Require-Absent $tempRoot
  $workspaceCreationAuthorized = $true
  Set-Location -LiteralPath $repo
  $lastStage = 'TOOL_NODE'
  if ($RulesAffectedKeys) { Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4' }
  else { Require-OwnedFile $node 92825416 '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237' }
  $lastStage = 'TOOL_PNPM_ENTRY'
  Require-OwnedFile $pnpmEntry 1464 'ff3224d46b47fbb24a7e9fe15fededef7e00892d07d4e376b6762d4899906bfd'
  $lastStage = 'TOOL_PNPM_BUNDLE'
  Require-OwnedFile $pnpmBundle 13891041 'ddc64218bc85fb88d28b5def06eb01fafb39cb67f7a9465ce736456658cc7f11'
  $lastStage = 'TOOL_FIREBASE_CLI'
  Require-OwnedFile $cli 229046258 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'
  $lastStage = 'STATIC'
  if ($RulesAffectedKeys) { Require-OwnedFile $staticBoundary 12824 '0a5ac92e1377014eb9aebc4a6206fedf2011edd98b533f7495ba42a0fd329bc6' }
  elseif ($SmsBrowserReservation) { Require-OwnedFile $staticBoundary 15152 '8ea7a9b97f614917a42cff6327d556107873eeac4c31d9291f6f5ef79fea0914' }
  elseif ($SmsReservation) { Require-OwnedFile $staticBoundary 11934 'f8161c2d345d8fcbe45bd4f76b6576209786d2e86cafad39975f275559e5e28f' }
  elseif ($SmsCallback) { Require-OwnedFile $staticBoundary 9192 '9c7c68585388b3987b9faa5c55c31c0d5b490d3d8c7fdea1538ca5a658629092' }
  elseif ($RecoveryDelivery) { Require-OwnedFile $staticBoundary 9116 '4827d5feb06b8bf121c45731805ffcfc95789766c27e6d9a1ed056d91d4d8e08' }
  else { Require-OwnedFile $staticBoundary 8812 'a214f98d6447032e01bd9efd05a38f946ae9c8caa548a84a52f6a6cd14e8b952' }
  & $node --test $staticBoundary
  if ($LASTEXITCODE -ne 0) { throw 'STATIC_BOUNDARY_FAILED' }
  if ($SmsBrowserReservation) {
    $browserClassifierTest = Join-Path $repo 'tests/package9-sms-browser-reservation-classifier.test.cjs'
    & $node --test $browserClassifierTest
    if ($LASTEXITCODE -ne 0) { throw 'CLASSIFIER_TEST_FAILED' }
  }
  $requiredNodeVersion = if ($RulesAffectedKeys) { 'v22.23.2' } else { 'v24.19.0' }
  if ((& $node --version 2>$null).Trim() -ne $requiredNodeVersion) { throw 'FILE_PROVENANCE' }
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
  if ($RecoveryDelivery) {
    $qClosureCommit = 'dcba9da488358ac5dcf237f61be9d5614d9c41ee'
    $qReviewedCommit = '5570ab9ad4a9631f976f0c210d31d793f11aeb91'
    $expected = @{
      'firebase.package9.recovery-delivery-emulator.json'='352c7f4b7334dd98f81fbd05bc1b7a53a4bccceaa805cd629a2b06ec1d3b2ee9'
      'firestore.package9.factor-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'
      'tests/security-emulator/package9-recovery-delivery.emulator.test.mjs'='65da99bc596a2fe76f73672e505533a469ca84409fc313d019317410d8c93a66'
      'tests/security-emulator/package9-recovery-delivery-fixture-safety.mjs'='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7'
      'tests/package9-recovery-delivery-emulator-boundary.test.mjs'='8b4737ca86ff85e0083679fc12577dd8320d8983c44b2dd45c7049d281205408'
      'tools/package9-factor-transaction-phase-classifier.js'='6408151dde2e84efae40df10b2f74fb453c1f2a70d8b883f0b400e3ea6ff1d6d'
      'tests/package9-recovery-delivery-classifier.test.cjs'='7c551ee4fcee339fdf4bf0d849c47d1bdedbca698e4fdf421da5910529035d44'
      'functions/privileged-factor-recovery-security-event.js'='8da074d88106d05083a3709f7f04524c97d65a1b163cb5c5ab79779895286ebe'
      'functions/privileged-factor-recovery-recipient-authority.js'='ccc6db7b45aac1546c1e7318cba5db2ffea1c01e7a5257d43fa0fd31b007656e'
      'functions/privileged-factor-recovery-route-policy.js'='a92d516daa8305568c2d42c6e050b5fa59cd6749934b2bf71f3214590af17fd8'
      'functions/privileged-factor-recovery-notification-policy.js'='1b00c61e68e4c76ed62eeff88ead917cac33ac8ff9920378285b0e3b0c099bfb'
      'functions/privileged-factor-recovery-notification-content.js'='2c989d1a5a075d7c3a6088d1e8e00d72ea3c0dd28f9207bc10557e8ec8e2b9ac'
      'functions/privileged-factor-recovery-delivery-envelope.js'='a183eaca9ed896755ddb82d704b1e7256f97f54672ec285801103188ee0a6654'
      'functions/privileged-factor-recovery-pending-envelope-store.js'='93e66f5c994fc80d0e256b6c94273c86058c3b47a3562987431256b06fa80494'
      'functions/privileged-factor-recovery-delivery-job-store.js'='573e64dc34df0e2e145018c487d0406e11aac15058f4be21a66cfa2a8ca94d31'
      'functions/privileged-factor-recovery-transport-contract.js'='47742a7c2ed9409c10c707517c6c07bed596185e2edb4b6d73f863ac3006681d'
      'functions/privileged-factor-recovery-accepted-receipt-store.js'='5d5267c00c3b8e30d78ff667f565727e857ce14e958cb065e27caff1f4cbf90a'
      'functions/privileged-factor-recovery-dispatch-intent-store.js'='36e0ddebb996f6d65fefd1accf5dc845b25ab9b94ee6e18223e65d8019cb5c0a'
      'functions/privileged-factor-recovery-transport-identity.js'='5fb9bfc995f45c75bc70a94d23a02830d80852e474bb05c44a7f0395958fdcd8'
      'functions/privileged-factor-recovery-accepted-receipt-evidence.js'='7886aebbcf0e60d018dc9e690cbf290ebd9b7b5e974a40a2ae29b21853ee8f30'
      'tests/security-emulator/package.json'='62301c8fe9dbf97a7def5a39d6486d297d0739d25cd9ca6e85751fb206cbfe94'
      'tests/security-emulator/pnpm-lock.yaml'='5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0'
      'tools/rules-affected-keys-client-preflight.cjs'='719f1281d63e37d170f9829b0bbbb700e20bd468e3a50849fd2d9701c2aca641'
      'tools/rules-affected-keys-run-lock.ps1'='78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
    }
  }
  if ($SmsCallback) {
    $expected = @{
      'firebase.package9.sms-callback-emulator.json'='e485851e00f9f5db63521fa68fd7e924310f1550aed52061fdd99712e86330c3'
      'firestore.package9.sms-callback-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'
      'tests/security-emulator/package9-sms-callback.emulator.test.mjs'='d4bd83e6e2494aff0126c70336b46eeb2888ed4c8dfc63872a2cc47069ddcea3'
      'tests/security-emulator/package9-sms-callback-contention-guard.mjs'='0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5'
      'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs'='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d'
      'functions/sms-delivery-callback-policy.js'='e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50'
      'functions/sms-delivery-callback-handler.js'='400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e'
      'functions/sms-delivery-callback-transaction-adapter.js'='b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a'
      'tools/package9-sms-callback-phase-classifier.js'='7c19e6d109441738e8c3bb237a12da789105bbba30519dafcc739185393d4d62'
      'tools/package9-factor-emulator-deps/package.json'='f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc'
      'tools/package9-factor-emulator-deps/pnpm-lock.yaml'='483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8'
      'tools/package9-factor-firestore-preflight.cjs'='840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
    }
  }
  if ($SmsReservation) {
    $expected = @{
      'firebase.package9.sms-reservation-emulator.json'='fb4dc4bc840accb4cc265e9c560cd393f7f99724f2516c0e86021e97326ef70c'
      'firestore.package9.sms-reservation-demo.rules'='7bff2de50c73415a3b12a6783f42ff621b1b04803ffc4e2634e6ba68e5d655f9'
      'tests/security-emulator/package9-sms-reservation.emulator.test.mjs'='b0a778299dfac5179ef73cb4c9181788ff60e33a2912cf08e233cf1cd29709da'
      'tests/security-emulator/package9-sms-callback-contention-guard.mjs'='0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5'
      'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs'='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d'
      'functions/sms-prepared-reservation.js'='3cf015e2fb081e99fc7df2789f0a5518feeedbd472b9b1fbae72081f571429bc'
      'functions/sms-preparation-facade.js'='5a2feffce11da88ee030a588c5566ea2d8e3702971e68f9b533ad7c0d2ff4156'
      'functions/sms-trusted-preparation-policy.js'='05b40fc3cae593e663658528293bc4e585da49bccfcc3767ad949656788a9461'
      'functions/sms-trusted-preparation-adapter.js'='3fcc481b5a99f4f1be694491e9293cb1382bf0650fcb590dcc7f3ce9479ce3c7'
      'functions/sms-send-callback-reconciliation.js'='71100f596c47c03747c573a8d356b3dc44c1a341762b6f26caaf55d211b7321a'
      'functions/sms-send-callback-composition.js'='90aef6a430bbaad01e08394f93a737f69d70a69d39e6c3824f4027c075eb237b'
      'functions/sms-delivery-callback-policy.js'='e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50'
      'functions/sms-delivery-callback-handler.js'='400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e'
      'functions/sms-delivery-callback-transaction-adapter.js'='b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a'
      'tools/package9-sms-reservation-phase-classifier.js'='d0b80c0a41f676e8111beb46b07029249960e881b3a40f1ebd63208ec2062433'
      'tools/package9-factor-emulator-deps/package.json'='f9884f296d7f7d702155fb9026eb5c7925f29b42e1c9216a35703d885bb092fc'
      'tools/package9-factor-emulator-deps/pnpm-lock.yaml'='483547d6b37b5c6735fb71ca2a2762ebd4208de88a914d498db13eefd7cd4bf8'
      'tools/package9-factor-firestore-preflight.cjs'='840f87215d42dda43617a68d3264b659633c1e6c53c3bf69b159f61f1f1ce61b'
    }
  }
  if ($SmsBrowserReservation) {
    $expected = @{
      'firebase.package9.sms-browser-reservation-emulator.json'='19e5ddb9c27759801d42f50d9c17daff481064cdb4398cc9aab435951c4cd0d4'
      'firestore.package9.sms-browser-reservation-demo.rules'='ed1e7c11f025d9464e80e4c4584711c474a0c9b0e07802618de8d02dddadec87'
      'tests/security-emulator/package9-sms-browser-reservation.emulator.test.mjs'='2645daf417d8ddf2577261c20c13467bc81a0ad2fdef7456a395648d62266ae7'
      'tests/package9-sms-browser-reservation-classifier.test.cjs'='48bd7a730f3a7062ef97e56e281823f7857d688682f679c4294481558bebaa90'
      'tools/package9-sms-browser-reservation-phase-classifier.js'='2326cff9eef269a4788f68648f1ba9136f63c9df434e2c6f4050f75330a3fdc5'
      'tools/package9-sms-browser-reservation-bootstrap.cjs'='14e5ca642a3f8322a895505fd3a6c137be5b33732ff270a3f84d0604f453e9b1'
      'tools/package9-frozen-dependency-resolver.cjs'='d6f7adcfaaba3ca627833395aea0b17984f4c48356ad2510503087e6c66c4afe'
      'tests/package9-frozen-dependency-resolver.test.cjs'='a7505909fdef028cecdad4ec9575c1dc82c281bf8be253b619e6d293090e8c39'
      'assets/js/sms-request-retry.js'='8a10b8311325e99eb807a400ba6ec5590c73fa1b131be22e3e0a0540486811d5'
      'assets/js/sms-browser-coordination.js'='a2296f45d2b5eed88dfee2b97e63237bf9b1f427735b32aa5a11c0af26782b57'
      'assets/js/sms-preparation-coordinator.js'='594f0ac0100a643d40d1a65c2d08606b348bef3b876235a7f59ef298d499bee4'
      'assets/js/sms-preparation-browser-composition.js'='b1b3d544391778f4dfe564cfeada3e4d9c600442523c3274ad2313a0c3b8fbfe'
      'functions/sms-prepared-reservation.js'='3cf015e2fb081e99fc7df2789f0a5518feeedbd472b9b1fbae72081f571429bc'
      'functions/sms-preparation-facade.js'='5a2feffce11da88ee030a588c5566ea2d8e3702971e68f9b533ad7c0d2ff4156'
      'functions/sms-trusted-preparation-adapter.js'='3fcc481b5a99f4f1be694491e9293cb1382bf0650fcb590dcc7f3ce9479ce3c7'
    }
  }
  if ($RulesAffectedKeys) {
    $expected = @{
      'firebase.rules-affected-keys-emulator.json'='88334d0686f5ec11ab66746c30aea867ad201ad79067503391f20e68f87f21d7'
      'firestore.rules'='1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'
      'firestore.employee-link.staging.rules'='5e5b73552c414da54f6ebd0531f486f9b161fc9102633b95e48cd7e4780bce2e'
      'tests/security-emulator/rules-affected-keys.emulator.test.mjs'='3ea813d85190f6225b3f3772fb80cb35d6d334e3ab29404c611154cb8d776216'
      'tests/rules-affected-keys-tap-marker.fixture.mjs'='cc951f9dee5975bb31f7dcee281aa05e35c16f175486fbf214b6e5b7b0d18a8e'
      'tests/rules-affected-keys-fixture-ownership.mjs'='44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
      'tools/rules-affected-keys-phase-classifier.js'='e89d8d3ecb55978e1fc3cc97e258b7c2fa16b40ab9eaf8d0e4e9515832642666'
      'tests/security-emulator/package.json'='62301c8fe9dbf97a7def5a39d6486d297d0739d25cd9ca6e85751fb206cbfe94'
      'tests/security-emulator/pnpm-lock.yaml'='5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0'
      'tools/rules-affected-keys-client-preflight.cjs'='719f1281d63e37d170f9829b0bbbb700e20bd468e3a50849fd2d9701c2aca641'
      'tools/rules-affected-keys-run-lock.ps1'='78113bb19d9227c3276f00428221dc171f85be61b3880eaa3208de78c9c8ea78'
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
  if ($RulesAffectedKeys) {
    $stagedTests = Join-Path $tempDeps 'tests\security-emulator'
    $null = New-Item -ItemType Directory -Path $stagedTests
    Copy-Item -LiteralPath (Join-Path $repo 'tests\security-emulator\rules-affected-keys.emulator.test.mjs') -Destination (Join-Path $stagedTests 'rules-affected-keys.emulator.test.mjs')
    Copy-Item -LiteralPath (Join-Path $repo 'tests\rules-affected-keys-fixture-ownership.mjs') -Destination (Join-Path $tempDeps 'tests\rules-affected-keys-fixture-ownership.mjs')
    Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination (Join-Path $tempDeps 'firestore.rules')
    Copy-Item -LiteralPath (Join-Path $repo 'firestore.rules') -Destination (Join-Path $tempRoot 'firestore.rules')
    Copy-Item -LiteralPath (Join-Path $repo 'firestore.employee-link.staging.rules') -Destination (Join-Path $tempDeps 'firestore.employee-link.staging.rules')
    Copy-Item -LiteralPath (Join-Path $repo 'firebase.rules-affected-keys-emulator.json') -Destination (Join-Path $tempDeps 'firebase.rules-affected-keys-emulator.json')
    $testFile = Join-Path $stagedTests 'rules-affected-keys.emulator.test.mjs'
    $config = Join-Path $tempDeps 'firebase.rules-affected-keys-emulator.json'
  }
  $lastStage = 'DEPENDENCY_PREFLIGHT'
  $preOut = Join-Path $tempRoot 'preflight-stdout.log'; $preErr = Join-Path $tempRoot 'preflight-stderr.log'
  $preResult = Invoke-Bounded $node @($depsPreflight) $tempRoot $preOut $preErr 10000
  Require-BoundedChildFile $preOut $tempRoot 256; Require-BoundedChildFile $preErr $tempRoot 256
  $expectedPreflight = if ($RulesAffectedKeys) { 'RULES_AFFECTED_KEYS_CLIENT_DEPENDENCY_PASS' } else { 'PACKAGE9_FACTOR_FIRESTORE_DEPENDENCY_PASS' }
  if ($preResult.ExitCode -ne 0 -or
      (Get-Content -LiteralPath $preOut -Raw) -ne $expectedPreflight -or
      (Get-Item -LiteralPath $preErr).Length -ne 0) { throw 'DEPENDENCY_PREFLIGHT' }
  $lastStage = 'JDK_DOWNLOAD'
  Invoke-BoundedJdkDownload 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' $tempZip 180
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
  $lastStage = 'RUN_ENV_FIXED'; if ((Set-FixedRunEnvironment $project $emulatorHost ([bool]($RecoveryDelivery -or $SmsCallback -or $SmsReservation))) -ne 'PASS') { throw 'RUN_ENV_FIXED' }
  if ($SmsBrowserReservation) {
    $lastStage = 'SIDE_CHANNEL_CREATE'; New-ExactMarkerFile $browserReservationSideChannel $tempRoot 'SIDE_CHANNEL_CREATE' | Out-Null
    $lastStage = 'SIDE_CHANNEL_VALIDATE'; try { Require-BoundedChildFile $browserReservationSideChannel $tempRoot 4096 } catch { throw 'SIDE_CHANNEL_VALIDATE' }
    $lastStage = 'SIDE_CHANNEL_ENV'; Set-FixedEnvironmentValue 'PAL_P9_BROWSER_RESERVATION_DIAG_FILE' $browserReservationSideChannel 'SIDE_CHANNEL_ENV'
  }
  $lastStage = 'COMMAND_PREP'
  $prepared = Get-ReviewedCommandArguments {
    if ($RulesAffectedKeys) { $command = "`"$node`" --test --test-reporter=tap --test-concurrency=1 `"$testFile`"" }
    else { $command = "`"$node`" --import `"$browserReservationBootstrapImport`" --test --test-reporter=tap --test-concurrency=1 `"$testFile`"" }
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
  if ($SmsBrowserReservation) {
    $browserReservationSideState = Get-FixedBrowserReservationSideState $browserReservationSideChannel $tempRoot
    $factorPhase = Resolve-BrowserReservationSidePhase $browserReservationSideState 'EXIT'
  }
  $lastStage = 'CLASSIFIER_PROCESS'
  $classArguments = @($classifier,[string]$result.ExitCode,$stdout,$stderr)
  if ($RecoveryDelivery) { $classArguments += 'recovery-delivery' }
  $classResult = Invoke-Bounded $node $classArguments $tempRoot $classOut $classErr 10000
  Require-BoundedChildFile $classOut $tempRoot 256; Require-BoundedChildFile $classErr $tempRoot 256
  if ($classResult.ExitCode -ne 0 -or (Get-Item $classErr).Length -ne 0) { throw 'CLASSIFIER_FAILED' }
  $record = (Get-Content -LiteralPath $classOut -Raw).Trim()
  if ($SmsBrowserReservation) {
    $browserClassifierRecord = Get-BrowserReservationClassifierRecord $record
    if ($null -eq $browserClassifierRecord) { throw 'CLASSIFIER_FAILED' }
    $browserReservationClassifierReason = $browserClassifierRecord.Reason
    if ($browserClassifierRecord.Valid -ne 1) { throw 'CLASSIFIER_FAILED' }
    $factorPhase = $browserClassifierRecord.Phase
  } elseif ($RulesAffectedKeys) {
    $rulesRecord = Get-RulesAffectedKeysClassifierRecord $record
    if ($null -eq $rulesRecord) { throw 'CLASSIFIER_FAILED' }
    $factorPhase = $rulesRecord.Phase; $rulesFailed = $rulesRecord.Failed
    $rulesPositive = $rulesRecord.Positive; $rulesSetup = $rulesRecord.Setup; $rulesFixtureCleanup = $rulesRecord.Cleanup; $rulesRunDiagnostic = $rulesRecord.Diagnostic
  } else { $factorPhase = Get-FixedPhase $record }
  $lastStage = if ($RulesAffectedKeys) { 'RULES_EVIDENCE' } else { 'ACCOUNT_EVIDENCE' }
  if (($RulesAffectedKeys -and $record -ne 'PHASE=PASS;COMPLETE=1;VALID=1;FAILED=NONE;POSITIVE=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24;SETUP=BEFORE_HOOK_COMPLETE;CLEANUP=1;RUN_DIAGNOSTIC=NONE') -or
      ($SmsBrowserReservation -and $record -ne 'PHASE=PASS;COMPLETE=1;VALID=1;REASON=PASS') -or
      (-not $RulesAffectedKeys -and -not $SmsBrowserReservation -and $record -ne 'PHASE=PASS;COMPLETE=1;VALID=1') -or $result.ExitCode -ne 0) {
    if ($RulesAffectedKeys) { throw 'RULES_AFFECTED_KEYS_MATRIX_FAILED' }
    elseif ($SmsBrowserReservation) { throw 'SMS_BROWSER_RESERVATION_MATRIX_FAILED' }
    elseif ($SmsReservation) { throw 'SMS_RESERVATION_MATRIX_FAILED' }
    elseif ($SmsCallback) { throw 'SMS_CALLBACK_MATRIX_FAILED' }
    elseif ($RecoveryDelivery) { throw 'RECOVERY_DELIVERY_MATRIX_FAILED' }
    throw 'FACTOR_MATRIX_FAILED'
  }
  $combined = (Get-Content -LiteralPath $stdout -Raw) + "`n" + (Get-Content -LiteralPath $stderr -Raw)
  if ($RulesAffectedKeys) {
    if ($combined -notmatch '(?m)^# tests 8$' -or $combined -notmatch '(?m)^# pass 8$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$' -or
        ([regex]::Matches($combined,'(?m)^# PAL_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP_COMPLETE$').Count -ne 1)) { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_EMULATOR_PASS'
  } elseif ($SmsReservation) {
    if ($combined -notmatch '(?m)^# tests 10$' -or $combined -notmatch '(?m)^# pass 10$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_SMS_RESERVATION_EMULATOR_PASS'
  } elseif ($SmsBrowserReservation) {
    if ($combined -notmatch '(?m)^# tests 3$' -or $combined -notmatch '(?m)^# pass 3$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_EMULATOR_PASS'
  } elseif ($SmsCallback) {
    if ($combined -notmatch '(?m)^# tests 7$' -or $combined -notmatch '(?m)^# pass 7$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_SMS_CALLBACK_EMULATOR_PASS'
  } elseif ($RecoveryDelivery) {
    if ($combined -notmatch '(?m)^# tests 1$' -or $combined -notmatch '(?m)^# pass 1$' -or
        $combined -notmatch '(?m)^# fail 0$' -or $combined -notmatch '(?m)^# skipped 0$') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_RECOVERY_DELIVERY_EMULATOR_PASS'
  } else {
    if ($combined -notmatch '# tests 3' -or $combined -notmatch '# pass 3' -or $combined -notmatch '# fail 0') { throw 'TEST_SUMMARY_MISSING' }
    Write-Output 'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_PASS'
  }
  $runCode = 0
} catch {
  $token = $_.Exception.Message
  if ($token -eq 'PROCESS_TIMEOUT' -and $SmsBrowserReservation) {
    $browserReservationSideState = Get-FixedBrowserReservationSideState $browserReservationSideChannel $tempRoot
    $factorPhase = Resolve-BrowserReservationSidePhase $browserReservationSideState 'TIMEOUT'
    if ($factorPhase -eq 'PHASE_UNDETERMINED') {
      try {
      $partialResult = Invoke-Bounded $node @($classifier,'partial',$stdout) $tempRoot $classOut $classErr 10000
      Require-BoundedChildFile $classOut $tempRoot 256; Require-BoundedChildFile $classErr $tempRoot 256
      if ($partialResult.ExitCode -eq 0 -and (Get-Item $classErr).Length -eq 0) {
        $partialRecord = (Get-Content -LiteralPath $classOut -Raw).Trim()
        $factorPhase = Resolve-BrowserReservationTimeoutPhase $factorPhase $partialRecord
      }
      } catch {
        if ($factorPhase -eq 'PHASE_UNDETERMINED') { $factorPhase = 'PHASE_UNDETERMINED' }
      }
    }
  }
  if ($token -match '^ACL_DIAG_(WORKSPACE|JDK_ROOT|BIN|JAVA)_(ACL_READ_FAILED|OWNER_UNTRUSTED|UNTRUSTED_WRITE_ACE|CREATOR_OWNER_UNTRUSTED|ACL_MODEL_INVALID)$') {
    $aclObject=$Matches[1]; $aclReason=$Matches[2]; $fixedReason='JDK'
  } else { $fixedReason = Get-FixedReason $token }
  $runCode = 1
} finally {
  $lastStageBeforeCleanup = $lastStage; $lastStage = 'CLEANUP'
  $cleanupFailed = $false
  if ($RulesAffectedKeys -and -not $runLockAcquired) { $cleanupPassed = $true }
  else {
    try {
      if ($workspaceCreationAuthorized -and (Test-Path -LiteralPath $tempRoot)) { Remove-ExactArtifacts }
      Require-Absent $tempRoot
      Require-PortsClear
    } catch { $cleanupFailed = $true }
    if ($RulesAffectedKeys -and $runLockAcquired) {
      try { $null = Remove-OwnedRulesAffectedKeysRunLock $runLock 'C:\Users\JVPAN\AppData\Local\Temp' $currentSid }
      catch { $cleanupFailed = $true }
    }
    if ($cleanupFailed) { $fixedReason = 'CLEANUP'; $runCode = 1 } else { $cleanupPassed = $true }
  }
}
if ($runCode -ne 0) {
  Write-Output "DIAG_RUNNER_STAGE=$lastStageBeforeCleanup"
  Write-Output "DIAG_RUNNER_REASON=$fixedReason"
  if ($SmsBrowserReservation) { Write-Output "DIAG_SMS_BROWSER_RESERVATION_PHASE=$factorPhase" }
  elseif ($RulesAffectedKeys) { Write-Output "DIAG_RULES_AFFECTED_KEYS_PHASE=$factorPhase" }
  elseif ($SmsReservation) { Write-Output "DIAG_SMS_RESERVATION_PHASE=$factorPhase" }
  elseif ($SmsCallback) { Write-Output "DIAG_SMS_CALLBACK_PHASE=$factorPhase" }
  elseif ($RecoveryDelivery) { Write-Output "DIAG_Q_PHASE=$factorPhase" }
  else { Write-Output "DIAG_FACTOR_PHASE=$factorPhase" }
  if ($SmsBrowserReservation) { Write-Output "DIAG_SMS_BROWSER_RESERVATION_SIDE=$browserReservationSideState" }
  if ($SmsBrowserReservation) { Write-Output "DIAG_SMS_BROWSER_RESERVATION_CLASSIFIER_REASON=$browserReservationClassifierReason" }
  if ($RulesAffectedKeys) { Write-Output "DIAG_RULES_AFFECTED_KEYS_FAILED=$rulesFailed"; Write-Output "DIAG_RULES_AFFECTED_KEYS_POSITIVE=$rulesPositive"; Write-Output "DIAG_RULES_AFFECTED_KEYS_SETUP=$rulesSetup"; Write-Output "DIAG_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP=$rulesFixtureCleanup"; Write-Output "DIAG_RULES_AFFECTED_KEYS_RUN_DIAGNOSTIC=$rulesRunDiagnostic" }
  if ($null -ne $aclObject -and $null -ne $aclReason) { Write-Output "DIAG_ACL_OBJECT=$aclObject"; Write-Output "DIAG_ACL_REASON=$aclReason" }
  if ($emulatorExit -is [int]) { Write-Output "DIAG_CHILD_EXIT=$emulatorExit" }
  if ($RulesAffectedKeys) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_EMULATOR_FAIL' }
  elseif ($SmsBrowserReservation) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_EMULATOR_FAIL' }
  elseif ($SmsReservation) { Write-Output 'PACKAGE9_SMS_RESERVATION_EMULATOR_FAIL' }
  elseif ($SmsCallback) { Write-Output 'PACKAGE9_SMS_CALLBACK_EMULATOR_FAIL' }
  elseif ($RecoveryDelivery) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_EMULATOR_FAIL' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_EMULATOR_FAIL' }
}
if ($RulesAffectedKeys) {
  if ($cleanupPassed) { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE8_RULES_AFFECTED_KEYS_CLEANUP_FAIL' }
} elseif ($SmsBrowserReservation) {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_SMS_BROWSER_RESERVATION_CLEANUP_FAIL' }
} elseif ($SmsReservation) {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_SMS_RESERVATION_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_SMS_RESERVATION_CLEANUP_FAIL' }
} elseif ($SmsCallback) {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_SMS_CALLBACK_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_SMS_CALLBACK_CLEANUP_FAIL' }
} elseif ($RecoveryDelivery) {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_RECOVERY_DELIVERY_CLEANUP_FAIL' }
} else {
  if ($cleanupPassed) { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_PASS' }
  else { Write-Output 'PACKAGE9_FACTOR_TRANSACTION_CLEANUP_FAIL' }
}
exit $runCode
