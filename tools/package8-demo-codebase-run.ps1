param([switch]$ProcessTreeAlgorithmSelfTest, [switch]$ClassifierInvocationSelfTest, [switch]$MainProcessInvocationSelfTest)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$cli = 'C:\Users\JVPAN\AppData\Local\Microsoft\WinGet\Packages\Google.FirebaseCLI_Microsoft.Winget.Source_8wekyb3d8bbwe\firebase.exe'
$tempZip = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package8-demo-db64f04-jdk.zip'
$tempRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package8-demo-db64f04'
$project = 'demo-pal-package8-employee-link-codebase'
$config = Join-Path $repo 'firebase.package8.codebase-emulator.json'
$node = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
$discovery = Join-Path $repo 'tests\security-emulator\package8-codebase-discovery.emulator.test.mjs'
$denials = Join-Path $repo 'tests\security-emulator\package8-browser-denials.emulator.test.mjs'
$classifier = Join-Path $repo 'tools\package8-demo-phase-classifier.js'
$mainProcessFixture = Join-Path $repo 'tests\package8-main-process-fixture.mjs'
$ports = @(5008, 8088, 9198, 4408, 9150, 8285)
$cleanupStarted = $false
$currentOwner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

function Hash-Of([string]$path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
}

function Require-PathAbsent([string]$path) {
  if ((Test-Path -LiteralPath $path) -or ((Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue) -ne $null)) {
    throw "PREEXISTING_PATH $path"
  }
}

function Require-CurrentOwner([string]$path) {
  if ((Get-Acl -LiteralPath $path).Owner -ne $currentOwner) { throw "OWNER_MISMATCH $path" }
}

function Require-PortsClear {
  foreach ($port in $ports) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
      throw "PORT_BUSY $port"
    }
  }
}

function Resolve-ExactDescendantProcessIds([object[]]$rows, [int]$rootProcessId) {
  $known = [System.Collections.Generic.HashSet[int]]::new()
  [void]$known.Add($rootProcessId)
  $descendants = [System.Collections.Generic.List[int]]::new()
  $changed = $true
  while ($changed) {
    $changed = $false
    foreach ($row in $rows) {
      $pidValue = [int]$row.ProcessId
      $parentValue = [int]$row.ParentProcessId
      if ($known.Contains($parentValue) -and -not $known.Contains($pidValue)) {
        [void]$known.Add($pidValue)
        $descendants.Add($pidValue)
        $changed = $true
      }
    }
  }
  return @($descendants)
}

function Get-ExactDescendantProcessIds([int]$rootProcessId) {
  $rows = @(Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId)
  return @(Resolve-ExactDescendantProcessIds $rows $rootProcessId)
}

function Stop-ExactProcessTree([int]$rootProcessId) {
  $descendants = @(Get-ExactDescendantProcessIds $rootProcessId)
  $targets = @($rootProcessId) + @($descendants | Sort-Object -Descending)
  foreach ($targetId in $targets) {
    Stop-Process -Id $targetId -Force -ErrorAction SilentlyContinue
  }
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    $remaining = @($targets | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
    if ($remaining.Count -eq 0) { return }
    Start-Sleep -Milliseconds 200
  } while ([DateTime]::UtcNow -lt $deadline)
  throw 'PROCESS_TREE_TERMINATION_FAILED'
}

function Require-ClassifierInput([string]$path, [string]$root) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path) { throw 'CLASSIFIER_INPUT_INVALID' }
  if ($item.Directory.FullName -ne $root) { throw 'CLASSIFIER_INPUT_INVALID' }
  Require-CurrentOwner $path
  if ($item.Length -gt 2097152) { throw 'CLASSIFIER_INPUT_INVALID' }
}

function Invoke-BoundedClassifier([int]$childExitCode, [string]$inputOne, [string]$inputTwo, [string]$root,
  [switch]$SelfTestInvalidArguments) {
  try {
    Require-ClassifierInput $inputOne $root
    Require-ClassifierInput $inputTwo $root
  } catch {
    return [pscustomobject]@{ Label = 'CLASSIFIER_INPUT_INVALID'; Record = $null }
  }
  $resultPath = Join-Path $root 'classifier-result.log'
  $errorPath = Join-Path $root 'classifier-error.log'
  try {
    Require-PathAbsent $resultPath
    Require-PathAbsent $errorPath
    $classifierArguments = if ($SelfTestInvalidArguments) { "`"$classifier`"" } else {
      "`"$classifier`" $childExitCode `"$inputOne`" `"$inputTwo`""
    }
    $child = Start-Process -FilePath $node -ArgumentList $classifierArguments `
      -NoNewWindow -PassThru -RedirectStandardOutput $resultPath -RedirectStandardError $errorPath
    $null = $child.Handle
    if (-not $child.WaitForExit(10000)) {
      Stop-ExactProcessTree $child.Id
      return [pscustomobject]@{ Label = 'CLASSIFIER_TIMEOUT'; Record = $null }
    }
    $child.WaitForExit()
    $child.Refresh()
    if ($child.ExitCode -ne 0) {
      return [pscustomobject]@{ Label = 'CLASSIFIER_NONZERO'; Record = $null; Code = $child.ExitCode }
    }
    Require-ClassifierInput $resultPath $root
    Require-ClassifierInput $errorPath $root
    if ((Get-Item -LiteralPath $resultPath).Length -gt 256 -or (Get-Item -LiteralPath $errorPath).Length -ne 0) {
      return [pscustomobject]@{ Label = 'CLASSIFIER_OUTPUT_INVALID'; Record = $null }
    }
    $record = (Get-Content -LiteralPath $resultPath -Raw).Trim()
    if ($record -notmatch '^PHASE=(PASS|CLI_BEFORE_TESTS|DIRECT_EXPORTS|FUNCTION_ENDPOINTS|RULES_INITIALIZATION|RULES_DENIAL_MATRIX|MANIFEST|CLEANUP|OVERALL_SIX_TESTS|PHASE_UNDETERMINED);COMPLETE=[01];VALID=[01]$') {
      return [pscustomobject]@{ Label = 'CLASSIFIER_OUTPUT_INVALID'; Record = $null }
    }
    return [pscustomobject]@{ Label = 'CLASSIFIER_OK'; Record = $record }
  } catch {
    return [pscustomobject]@{ Label = 'CLASSIFIER_OUTPUT_INVALID'; Record = $null }
  } finally {
    foreach ($path in @($resultPath, $errorPath)) {
      if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
  }
}

function ConvertTo-WindowsCommandLineArgument([string]$value) {
  if ($value.Length -gt 0 -and $value -notmatch '[\s"]') { return $value }
  $builder = [System.Text.StringBuilder]::new()
  [void]$builder.Append('"')
  $slashes = 0
  foreach ($character in $value.ToCharArray()) {
    if ($character -eq '\') { $slashes++; continue }
    if ($character -eq '"') {
      [void]$builder.Append(('\' * (($slashes * 2) + 1)))
      [void]$builder.Append('"')
      $slashes = 0
      continue
    }
    if ($slashes -gt 0) { [void]$builder.Append(('\' * $slashes)); $slashes = 0 }
    [void]$builder.Append($character)
  }
  if ($slashes -gt 0) { [void]$builder.Append(('\' * ($slashes * 2))) }
  [void]$builder.Append('"')
  return $builder.ToString()
}

function Invoke-BoundedMainProcess([string]$filePath, [string[]]$arguments, [string]$workingDirectory,
  [string]$stdoutPath, [string]$stderrPath, [int]$timeoutMilliseconds,
  [switch]$SelfTestFailBeforeStart, [switch]$SelfTestFailAfterStart) {
  Require-PathAbsent $stdoutPath
  Require-PathAbsent $stderrPath
  $stdoutStream = $null
  $stderrStream = $null
  $process = $null
  $stdoutCopy = $null
  $stderrCopy = $null
  $processStarted = $false
  $processCompleted = $false
  try {
    $stdoutStream = [System.IO.File]::Open($stdoutPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    if ($SelfTestFailBeforeStart) { throw 'SELF_TEST_PRESTART_SINK_FAILURE' }
    $stderrStream = [System.IO.File]::Open($stderrPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $filePath
    $startInfo.WorkingDirectory = $workingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.Arguments = (($arguments | ForEach-Object { ConvertTo-WindowsCommandLineArgument $_ }) -join ' ')
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw 'MAIN_PROCESS_START_FAILED' }
    $processStarted = $true
    if ($MainProcessInvocationSelfTest) { $script:LastMainSelfTestPid = $process.Id }
    $null = $process.Handle
    if ($SelfTestFailAfterStart) { throw 'SELF_TEST_POSTSTART_COPY_FAILURE' }
    $stdoutCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdoutStream)
    $stderrCopy = $process.StandardError.BaseStream.CopyToAsync($stderrStream)
    if (-not $process.WaitForExit($timeoutMilliseconds)) {
      Stop-ExactProcessTree $process.Id
      $processCompleted = $true
      if (-not [System.Threading.Tasks.Task]::WaitAll(@($stdoutCopy, $stderrCopy), 5000)) {
        throw 'MAIN_PROCESS_STREAM_DRAIN_FAILED'
      }
      return [pscustomobject]@{ Label = 'MAIN_PROCESS_TIMEOUT'; ExitCode = $null }
    }
    $process.WaitForExit()
    $null = $stdoutCopy.GetAwaiter().GetResult()
    $null = $stderrCopy.GetAwaiter().GetResult()
    $process.Refresh()
    $capturedExitCode = [int]$process.ExitCode
    $processCompleted = $true
    return [pscustomobject]@{ Label = 'MAIN_PROCESS_EXIT'; ExitCode = $capturedExitCode }
  } catch {
    if ($processStarted -and -not $processCompleted) {
      Stop-ExactProcessTree $process.Id
      $processCompleted = $true
      $copies = @(@($stdoutCopy, $stderrCopy) | Where-Object { $null -ne $_ })
      if ($copies.Count -gt 0 -and -not [System.Threading.Tasks.Task]::WaitAll($copies, 5000)) {
        throw 'MAIN_PROCESS_STREAM_DRAIN_FAILED'
      }
    }
    throw 'MAIN_PROCESS_INVOCATION_FAILED'
  } finally {
    if ($null -ne $stdoutStream) { $stdoutStream.Dispose() }
    if ($null -ne $stderrStream) { $stderrStream.Dispose() }
    if ($null -ne $process) { $process.Dispose() }
  }
}

if ($ProcessTreeAlgorithmSelfTest) {
  $syntheticRows = @(
    [pscustomobject]@{ ProcessId = 11; ParentProcessId = 10 },
    [pscustomobject]@{ ProcessId = 12; ParentProcessId = 11 },
    [pscustomobject]@{ ProcessId = 13; ParentProcessId = 12 },
    [pscustomobject]@{ ProcessId = 99; ParentProcessId = 1 }
  )
  $resolved = @(Resolve-ExactDescendantProcessIds $syntheticRows 10 | Sort-Object)
  if (($resolved -join ',') -ne '11,12,13') { throw 'PROCESS_TREE_SELF_TEST_FAILED' }
  Write-Output 'PROCESS_TREE_SELF_TEST_PASS'
  exit 0
}

if ($ClassifierInvocationSelfTest) {
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package8-classifier invocation-selftest'
  Require-PathAbsent $selfRoot
  try {
    New-Item -ItemType Directory -Path $selfRoot | Out-Null
    $one = Join-Path $selfRoot 'input one.log'
    $two = Join-Path $selfRoot 'input two.log'
    $markers = @('DISCOVERY_GUARD','DIRECT_EXPORTS','FUNCTIONS_POLLING','FUNCTIONS_ENDPOINTS','RULES_GUARD',
      'RULES_INITIALIZED','ACTOR_ANONYMOUS','ACTOR_EMPLOYEE','ACTOR_OFFICE','ACTOR_ADMIN','MANIFEST','CLEANUP')
    [IO.File]::WriteAllText($one, (($markers | ForEach-Object { "# P8_PHASE $_" }) -join "`n"))
    [IO.File]::WriteAllText($two, '')
    $validResult = Invoke-BoundedClassifier 0 $one $two $selfRoot
    if ($validResult.Record -ne 'PHASE=PASS;COMPLETE=1;VALID=1') {
      throw 'CLASSIFIER_SELF_TEST_VALID_FAILED'
    }
    [IO.File]::WriteAllText($one, '')
    if ((Invoke-BoundedClassifier 1 $one $two $selfRoot).Record -ne 'PHASE=CLI_BEFORE_TESTS;COMPLETE=0;VALID=1') { throw 'CLASSIFIER_SELF_TEST_EMPTY_FAILED' }
    [IO.File]::WriteAllText($one, "# P8_PHASE DIRECT_EXPORTS`n")
    if ((Invoke-BoundedClassifier 1 $one $two $selfRoot).Record -ne 'PHASE=PHASE_UNDETERMINED;COMPLETE=0;VALID=0') { throw 'CLASSIFIER_SELF_TEST_MALFORMED_FAILED' }
    [IO.File]::WriteAllText($one, '')
    if ((Invoke-BoundedClassifier 1 $one $two $selfRoot -SelfTestInvalidArguments).Label -ne 'CLASSIFIER_NONZERO') { throw 'CLASSIFIER_SELF_TEST_NONZERO_FAILED' }
    if ((Invoke-BoundedClassifier 1 (Join-Path $selfRoot 'missing.log') $two $selfRoot).Label -ne 'CLASSIFIER_INPUT_INVALID') { throw 'CLASSIFIER_SELF_TEST_MISSING_FAILED' }
    $oversized = New-Object byte[] 2097153
    [IO.File]::WriteAllBytes($one, $oversized)
    if ((Invoke-BoundedClassifier 1 $one $two $selfRoot).Label -ne 'CLASSIFIER_INPUT_INVALID') { throw 'CLASSIFIER_SELF_TEST_OVERSIZE_FAILED' }
    Write-Output 'CLASSIFIER_INVOCATION_SELF_TEST_PASS'
    exit 0
  } finally {
    if (Test-Path -LiteralPath $selfRoot) { Remove-Item -LiteralPath $selfRoot -Recurse -Force }
    Require-PathAbsent $selfRoot
  }
}

if ($MainProcessInvocationSelfTest) {
  $selfRoot = 'C:\Users\JVPAN\AppData\Local\Temp\pal-package8-main invocation-selftest'
  Require-PathAbsent $selfRoot
  try {
    New-Item -ItemType Directory -Path $selfRoot | Out-Null
    $stdout = Join-Path $selfRoot 'main stdout.log'
    $stderr = Join-Path $selfRoot 'main stderr.log'
    $spacedConfig = 'C:\Users\JVPAN\OneDrive\Documents\PAL config with spaces.json'
    $testCommandArgument = 'node --test --test-reporter=tap "two exact tests.mjs"'
    $argvResult = Invoke-BoundedMainProcess $node @($mainProcessFixture, 'argv', '--config', $spacedConfig,
      $testCommandArgument) $selfRoot $stdout $stderr 10000
    if (@($argvResult).Count -ne 1) { throw 'MAIN_PROCESS_RESULT_SHAPE_FAILED' }
    if ($argvResult.ExitCode -ne 0 -or (Get-Content -LiteralPath $stdout -Raw).Trim() -ne 'MAIN_ARGV_FIXTURE_PASS') {
      throw 'MAIN_PROCESS_ARGV_SELF_TEST_FAILED'
    }
    Remove-Item -LiteralPath $stdout, $stderr -Force
    $exitResult = Invoke-BoundedMainProcess $node @($mainProcessFixture, 'exit23') $selfRoot $stdout $stderr 10000
    if ($exitResult.ExitCode -ne 23) { throw 'MAIN_PROCESS_EXIT_SELF_TEST_FAILED' }
    Remove-Item -LiteralPath $stdout, $stderr -Force
    $timeoutResult = Invoke-BoundedMainProcess $node @($mainProcessFixture, 'timeout') $selfRoot $stdout $stderr 250
    if ($timeoutResult.Label -ne 'MAIN_PROCESS_TIMEOUT') { throw 'MAIN_PROCESS_TIMEOUT_SELF_TEST_FAILED' }
    Remove-Item -LiteralPath $stdout, $stderr -Force
    $startCountBefore = $script:LastMainSelfTestPid
    try { Invoke-BoundedMainProcess $node @($mainProcessFixture, 'timeout') $selfRoot $stdout $stderr 10000 -SelfTestFailBeforeStart } catch {}
    if ($script:LastMainSelfTestPid -ne $startCountBefore) { throw 'MAIN_PROCESS_PRESTART_SELF_TEST_FAILED' }
    Remove-Item -LiteralPath $stdout -Force
    try { Invoke-BoundedMainProcess $node @($mainProcessFixture, 'timeout') $selfRoot $stdout $stderr 10000 -SelfTestFailAfterStart } catch {}
    if (Get-Process -Id $script:LastMainSelfTestPid -ErrorAction SilentlyContinue) { throw 'MAIN_PROCESS_POSTSTART_SELF_TEST_FAILED' }
    Remove-Item -LiteralPath $stdout, $stderr -Force
    Write-Output 'MAIN_PROCESS_INVOCATION_SELF_TEST_PASS'
    exit 0
  } finally {
    if (Test-Path -LiteralPath $selfRoot) { Remove-Item -LiteralPath $selfRoot -Recurse -Force }
    Require-PathAbsent $selfRoot
  }
}

function Remove-ExactTemporaryArtifacts {
  if (Test-Path -LiteralPath $tempZip) {
    $item = Get-Item -LiteralPath $tempZip -Force
    Require-CurrentOwner $tempZip
    $safeZip = -not $item.PSIsContainer -and $item.LinkType -eq $null -and $item.FullName -eq $tempZip
    if ($safeZip) {
      Remove-Item -LiteralPath $tempZip -Force
    } else { throw "CLEANUP_REFUSED $tempZip" }
  }
  if (Test-Path -LiteralPath $tempRoot) {
    $item = Get-Item -LiteralPath $tempRoot -Force
    $expectedParent = 'C:\Users\JVPAN\AppData\Local\Temp'
    Require-CurrentOwner $tempRoot
    $safeRoot = $item.PSIsContainer -and $item.LinkType -eq $null -and $item.FullName -eq $tempRoot
    $safeParent = $item.Parent.FullName -eq $expectedParent
    if ($safeRoot -and $safeParent) {
      Remove-Item -LiteralPath $tempRoot -Recurse -Force
    } else { throw "CLEANUP_REFUSED $tempRoot" }
  }
  Require-PathAbsent $tempZip
  Require-PathAbsent $tempRoot
}

$cliItem = Get-Item -LiteralPath $cli -Force
$cliTypeBad = $cliItem.PSIsContainer -or $cliItem.LinkType -ne $null -or $cliItem.FullName -ne $cli
$cliResolveBad = (Resolve-Path -LiteralPath $cli).Path -ne $cli
if ($cliTypeBad -or $cliResolveBad) { throw 'FIREBASE_CLI_TYPE_MISMATCH' }
Require-CurrentOwner $cli
if ($cliItem.Length -ne 229046258) { throw 'FIREBASE_CLI_SIZE_MISMATCH' }
if ((Hash-Of $cli) -ne 'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8') { throw 'FIREBASE_CLI_HASH_MISMATCH' }
$staticBoundary = Join-Path $repo 'tests\package8-codebase-emulator-boundary.test.mjs'
$nodeItem = Get-Item -LiteralPath $node -Force
$nodeTypeBad = $nodeItem.PSIsContainer -or $nodeItem.LinkType -ne $null -or $nodeItem.FullName -ne $node
$nodeResolveBad = (Resolve-Path -LiteralPath $node).Path -ne $node
if ($nodeTypeBad -or $nodeResolveBad) { throw 'PINNED_NODE_TYPE_MISMATCH' }
Require-CurrentOwner $node
if ($nodeItem.Length -ne 92825416) { throw 'PINNED_NODE_SIZE_MISMATCH' }
if ((Hash-Of $node) -ne '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237') { throw 'PINNED_NODE_HASH_MISMATCH' }
$staticItem = Get-Item -LiteralPath $staticBoundary -Force
$staticTypeBad = $staticItem.PSIsContainer -or $staticItem.LinkType -ne $null
$staticResolveBad = (Resolve-Path -LiteralPath $staticBoundary).Path -ne $staticBoundary
if ($staticTypeBad -or $staticResolveBad) { throw 'STATIC_BOUNDARY_TYPE_MISMATCH' }
if ((Hash-Of $staticBoundary) -ne 'ee1563814ae178f95acdc1dbb23c6fbc7ddb9e4fe3d6c6e86a1eb036515fdd1c') {
  throw 'STATIC_BOUNDARY_HASH_MISMATCH'
}
& $node --test $staticBoundary
if ($LASTEXITCODE -ne 0) { throw 'STATIC_BOUNDARY_FAILED' }
$nodeVersion = (& $node --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $nodeVersion -ne 'v24.19.0') { throw 'PINNED_NODE_VERSION_MISMATCH' }
Write-Output 'DIAG_EXTERNAL_NODE_VERSION=v24.19.0'

$env:CI = '1'
$env:FIREBASE_CLI_DISABLE_UPDATE_CHECK = '1'
$version = (& $cli --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $version -ne '14.11.0') { throw 'FIREBASE_CLI_VERSION_MISMATCH' }
Write-Output 'DIAG_CLI_VERSION=14.11.0'
Write-Output 'DIAG_REQUESTED_ENGINE=node22'

Require-PathAbsent $tempZip
Require-PathAbsent $tempRoot
Require-PortsClear

$expected = @{
  'firebase.package8.codebase-emulator.json' = 'e451da4216b01927b3c850e1de428753ba0bfc636a78bc8b0cd82a2aacefd58d'
  'functions-employee-link/.env.demo-pal-package8-employee-link-codebase' = '6e6ef1af6b6f11382afa42347db399480b6d11641ddc337266cf5573ed398c35'
  'tests/security-emulator/package8-codebase-discovery.emulator.test.mjs' = 'cef0f3904af3baad772cfacf81195a148d56b8dd3ab9b71e2b55a0efccd6ddde'
  'tests/security-emulator/package8-browser-denials.emulator.test.mjs' = '7d60420aa4da3fd61ab0132db0d227eef00a5413015345dfd5d841d293fa9c41'
  'functions-employee-link/index.js' = '671e7785f30e3f7179c423ef61cc0419eebf25aecaeff5f60633fb76612bdb55'
  'tools/package8-demo-phase-classifier.js' = 'd7f44bdc3258db25d1f4786be483c717bcf3993ad49c9cfd53ac347f07de0112'
  'tests/package8-main-process-fixture.mjs' = '07a7a72176ff1fa1e48c1ca95a936ad5140d5f3473fd7e21550a2d3fcbdf63e4'
}
foreach ($entry in $expected.GetEnumerator()) {
  $path = Join-Path $repo $entry.Key
  if ((Hash-Of $path) -ne $entry.Value) { throw "SOURCE_HASH_MISMATCH $($entry.Key)" }
}

try {
  $cleanupStarted = $true
  Invoke-WebRequest -Uri 'https://aka.ms/download-jdk/microsoft-jdk-21.0.12.1-windows-x64.zip' -OutFile $tempZip
  $zipItem = Get-Item -LiteralPath $tempZip -Force
  Require-CurrentOwner $tempZip
  if ($zipItem.Length -ne 201096952) { throw 'JDK_SIZE_MISMATCH' }
  if ((Hash-Of $tempZip) -ne '192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f') { throw 'JDK_HASH_MISMATCH' }
  New-Item -ItemType Directory -Path $tempRoot | Out-Null
  Require-CurrentOwner $tempRoot
  Expand-Archive -LiteralPath $tempZip -DestinationPath $tempRoot
  $java = @(Get-ChildItem -LiteralPath $tempRoot -Filter java.exe -File -Recurse)
  if ($java.Count -ne 1) { throw 'JDK_LAYOUT_MISMATCH' }
  $javaHome = $java[0].Directory.Parent.FullName
  $env:JAVA_HOME = $javaHome
  $env:Path = "$($java[0].Directory.FullName);$(Split-Path -Parent $node);$env:Path"
  $env:GCLOUD_PROJECT = $project
  $env:PAL_PACKAGE8_FUNCTIONS_EMULATOR_ENDPOINT = '127.0.0.1:5008'
  $env:FUNCTIONS_DISCOVERY_TIMEOUT = '30000'
  $testCommand = "`"$node`" --test --test-reporter=tap --test-concurrency=1 `"$discovery`" `"$denials`""
  $stdoutPath = Join-Path $tempRoot 'emulator-stdout.log'
  $stderrPath = Join-Path $tempRoot 'emulator-stderr.log'
  $arguments = @('emulators:exec', '--project', $project, '--config', $config,
    '--only', 'functions,firestore,storage', $testCommand)
  $mainResult = Invoke-BoundedMainProcess $cli $arguments $tempRoot $stdoutPath $stderrPath 180000
  if ($mainResult.Label -eq 'MAIN_PROCESS_TIMEOUT') {
    Write-Output 'DIAG_DISCOVERY=RUNNER_TIMEOUT'
    throw 'PACKAGE8_DEMO_TOTAL_TIMEOUT'
  }
  if ($mainResult.Label -ne 'MAIN_PROCESS_EXIT' -or $mainResult.ExitCode -isnot [int]) { throw 'MAIN_PROCESS_RESULT_INVALID' }
  $mainExitCode = [int]$mainResult.ExitCode
  $combined = (Get-Content -LiteralPath $stdoutPath -Raw) + "`n" + (Get-Content -LiteralPath $stderrPath -Raw)
  if ($combined -match 'Failed to load function definition from source|Timeout after') {
    Write-Output 'DIAG_FUNCTIONS_REACHABLE=0'
    Write-Output 'DIAG_DISCOVERY=SOURCE_LOAD_FAILURE'
    throw 'FUNCTIONS_DISCOVERY_FAILED'
  }
  $classifierResult = Invoke-BoundedClassifier $mainExitCode $stdoutPath $stderrPath $tempRoot
  if ($classifierResult.Label -ne 'CLASSIFIER_OK') {
    Write-Output "DIAG_CLASSIFIER=$($classifierResult.Label)"
    throw 'PHASE_CLASSIFIER_FAILED'
  }
  $classification = $classifierResult.Record
  if ($classification -notmatch '^PHASE=([A-Z_]+);COMPLETE=([01]);VALID=([01])$') { throw 'PHASE_CLASSIFIER_FAILED' }
  $phase = $Matches[1]
  if ($mainExitCode -ne 0) {
    Write-Output "DIAG_FAILURE_PHASE=$phase"
    Write-Output 'DIAG_DISCOVERY=NONZERO_EXIT'
    throw "PACKAGE8_DEMO_EXIT_$mainExitCode"
  }
  $testsPassed = $combined -match 'tests 6' -and $combined -match 'pass 6' -and $combined -match 'fail 0'
  $functionsPassed = $combined -match 'PACKAGE8_FUNCTIONS_ENDPOINTS_PASS count=7'
  if (-not $testsPassed -or -not $functionsPassed -or $classification -ne 'PHASE=PASS;COMPLETE=1;VALID=1') {
    Write-Output 'DIAG_FUNCTIONS_REACHABLE=0'
    Write-Output 'DIAG_DISCOVERY=EVIDENCE_MISSING'
    throw 'PACKAGE8_DEMO_EVIDENCE_MISSING'
  }
  Write-Output 'DIAG_FUNCTIONS_REACHABLE=1'
  Write-Output 'DIAG_DISCOVERY=PASS'
  Require-PortsClear
  Write-Output 'PACKAGE8_DEMO_PASS'
} finally {
  if ($cleanupStarted) { Remove-ExactTemporaryArtifacts }
  Require-PortsClear
  Write-Output 'PACKAGE8_DEMO_CLEANUP_PASS'
}
