# FUTURE RUNNER SOURCE ONLY. Offline preparation may AST-parse, NEVER invoke.
param([switch]$ApprovedLoopbackDomRun,[switch]$Worker,[string]$Executor='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedLoopbackDomRun -or $Executor -cne 'CONTROL_ROOM'){
  Write-Output 'P8_LOOPBACK_STOP|SPECIFIC_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-loopback-dom-r02'
$hostFile='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$node='C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$sourceRepo=if($Worker){Join-Path $root 'source'}else{$repo}
$self=Join-Path $sourceRepo 'tools\package8-loopback-supervised-source.ps1'
$currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$lock=$null;$service=$null;$stage='PARENT_GATE';$code=1;$unsafe=$false
function Write-PalFixedCreateNew([string]$name,[string]$text){
  if($name -cnotin @('ATTEMPT_STARTED','SUPERVISOR_READY','independent-server-receipt.json') -or [Text.Encoding]::UTF8.GetByteCount($text) -gt 8192){throw 'FIXED_EVIDENCE_SCOPE'}
  $stream=[IO.File]::Open((Join-Path $root $name),'CreateNew','Write','None')
  try{$b=[Text.Encoding]::UTF8.GetBytes($text);$stream.Write($b,0,$b.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
try{
  if($PSCommandPath -cne $self){throw 'ENTRY_PATH'}
  if($Worker){
    $parentText=[Environment]::GetEnvironmentVariable('PAL_LOOPBACK_SUPERVISOR_PID')
    if($parentText -cnotmatch '^[1-9][0-9]{0,9}$'){throw 'SUPERVISOR_REQUIRED'}
    $thisProcess=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -ErrorAction Stop
    $parent=Get-CimInstance Win32_Process -Filter ('ProcessId='+$parentText) -ErrorAction Stop
    if($null -eq $parent -or $thisProcess.ParentProcessId -ne [long]$parentText -or $parent.ExecutablePath -cne $hostFile -or
      $parent.CommandLine -notlike '*package8-loopback-supervised-source.ps1*'){throw 'SUPERVISOR_REQUIRED'}
  }
  $stage='HELPERS';$loader=Join-Path $sourceRepo 'tools\package8-field-read-transaction-run.ps1';$item=Get-Item -LiteralPath $loader -Force
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -cne $loader -or $item.Length -ne 16163 -or
    (Get-Acl -LiteralPath $loader).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $currentSid -or
    (Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant() -cne 'c1bc22ec4150df35f27c5a706fc5754702fcf48fb85a0c832434b1a1d554bad8'){throw 'HELPER_PIN'}
  $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($loader,[ref]$tokens,[ref]$errors)
  $definition=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Import-ReviewedDefinitions'},$false))
  if($errors.Count -or $definition.Count -ne 1){throw 'HELPER_PARSE'};. ([scriptblock]::Create($definition[0].Extent.Text))
  Import-ReviewedDefinitions (Join-Path $sourceRepo 'tools\package8-current-source-registry-validation.ps1') 29130 '4f18e32fd1c0ac9c3f912c43aa6d1f4fdd5408afbc591bf15da7370a1771bb01' @(
    'Hash-Of','Require-Absent','Get-OwnerSid','Require-OwnedFile','Quote-WindowsArgument','Resolve-Descendants','Update-TrackedDescendants',
    'Stop-ExactTree','Wait-CopyTasks','Invoke-BoundedCapped','Set-ExactWorkspaceAcl','Require-ExactWorkspaceAcl','Initialize-SecureWorkspace') -StreamType
  $stage='PINS';Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $hostFile 301368 '362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139'
  $manifestPath=Join-Path $sourceRepo 'PAL_CONTROL\PACKAGE_8_LOOPBACK_RUNTIME_SOURCE_MANIFEST.json'
  Require-OwnedFile $manifestPath 7003 '069fd3b0f28392d212d8e1df6e867a6e6cfc410e85b7a1d05bda15507ac5aace'
  $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json
  foreach($pin in $manifest.files){Require-OwnedFile (Join-Path $sourceRepo $pin.file) $pin.bytes $pin.sha256}
  Import-ReviewedDefinitions (Join-Path $sourceRepo 'tools\package8-owned-local-service.ps1') 3885 '8a3036d163d1b7b3792500a981a0fce8fa9adc16bbaa530d6306a6804d1e47c9' @('Start-OwnedLocalService','Stop-OwnedLocalService')
  Import-ReviewedDefinitions (Join-Path $sourceRepo 'tools\package8-loopback-observation.ps1') 4139 'e511b820aee42c428efd80b83a4101f1895679de1fb3b6cccd6a4b0fdae43870' @(
    'Test-PalLoopbackInteger','Test-PalLoopbackFields','Get-PalLoopbackListenerDecision','New-PalLoopbackObservation')
  Import-ReviewedDefinitions (Join-Path $sourceRepo 'tools\package8-loopback-os-observer-source.ps1') 2415 'f80238fdd7e85d1bf9683ec11abe78450d85e48d15c6eeddd82f1fdf82b0233d' @(
    'Read-PalLoopbackListenerSnapshot','Read-PalLoopbackRunningSnapshot','Read-PalLoopbackStoppedSnapshot')
  $environment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'PATH'=(Split-Path $node -Parent);'CI'='1';'NODE_NO_WARNINGS'='1';
    'HOME'=(Join-Path $root 'home');'USERPROFILE'=(Join-Path $root 'home');'TEMP'=(Join-Path $root 'temp');'TMP'=(Join-Path $root 'temp');
    'APPDATA'=(Join-Path $root 'appdata');'LOCALAPPDATA'=(Join-Path $root 'localappdata');'XDG_CONFIG_HOME'=(Join-Path $root 'home')}
  if(-not $Worker){
    $stage='PREFLIGHT';Require-Absent $root
    if(@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -eq 41937}).Count){throw 'PORT_NOT_CLEAR'}
    Initialize-SecureWorkspace $root
    $lock=[IO.File]::Open((Join-Path $root 'supervisor.lock'),'CreateNew','ReadWrite','None')
    foreach($name in @('home','temp','appdata','localappdata')){New-Item -ItemType Directory -Path (Join-Path $root $name)|Out-Null}
    $stage='PRIVATE_SOURCE_SNAPSHOT';$snapshotRoot=Join-Path $root 'source'
    New-Item -ItemType Directory -Path $snapshotRoot|Out-Null
    $pins=@($manifest.files)+@([pscustomobject]@{file='PAL_CONTROL/PACKAGE_8_LOOPBACK_RUNTIME_SOURCE_MANIFEST.json';bytes=7003;sha256='069fd3b0f28392d212d8e1df6e867a6e6cfc410e85b7a1d05bda15507ac5aace'},
      [pscustomobject]@{file='tools/package8-loopback-supervised-source.ps1';bytes=(Get-Item -LiteralPath $self).Length;sha256=(Hash-Of $self)})
    foreach($pin in $pins){
      if($pin.file -cnotmatch '^(index\.html|assets/js/[A-Za-z0-9_-]+\.js|tools/[A-Za-z0-9_-]+\.(mjs|ps1)|tests/security-browser/[A-Za-z0-9_-]+\.mjs|PAL_CONTROL/PACKAGE_8_LOOPBACK_RUNTIME_SOURCE_MANIFEST\.json)$'){throw 'SNAPSHOT_SCOPE'}
      $original=Join-Path $repo $pin.file;Require-OwnedFile $original $pin.bytes $pin.sha256
      $bytes=[IO.File]::ReadAllBytes($original)
      if($bytes.Length -ne $pin.bytes -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $pin.sha256){throw 'SOURCE_DRIFT'}
      $target=Join-Path $snapshotRoot $pin.file;$directory=Split-Path $target -Parent
      if(-not (Test-Path -LiteralPath $directory)){New-Item -ItemType Directory -Path $directory -Force|Out-Null}
      $stream=[IO.File]::Open($target,'CreateNew','Write','None')
      try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
      Require-OwnedFile $target $pin.bytes $pin.sha256
    }
    Write-PalFixedCreateNew 'ATTEMPT_STARTED' "ONE_LOOPBACK_ATTEMPT_NO_RETRY`n"
    $environment['PAL_LOOPBACK_SUPERVISOR_PID']=[string]$PID
    $stage='BOUNDED_WORKER'
    $r=Invoke-BoundedCapped $hostFile @('-NoProfile','-File',(Join-Path $snapshotRoot 'tools\package8-loopback-supervised-source.ps1'),'-ApprovedLoopbackDomRun','-Worker','-Executor','CONTROL_ROOM') $root (Join-Path $root 'worker.stdout') (Join-Path $root 'worker.stderr') 75000 65536 $environment
    if($r.ExitCode -ne 0 -or $r.StderrLength -ne 0 -or [IO.File]::ReadAllText((Join-Path $root 'worker.stdout')).Trim() -cne 'P8_LOOPBACK_WORKER_SERVER_ONLY_PASS'){throw 'WORKER_FAILED'}
    Require-ExactWorkspaceAcl $root;$code=0;Write-Output 'P8_LOOPBACK_SUPERVISOR_SERVER_ONLY_PASS|BROWSER_UNVERIFIED'
  }else{
    $stage='WORKER_ROOT';Require-ExactWorkspaceAcl $root
    Require-OwnedFile (Join-Path $root 'ATTEMPT_STARTED') 30 '37d06a646f9c1389659620c173bab0e946b3251dfe73a362fe17fa53dc8283b2'
    $watch=[Diagnostics.Stopwatch]::StartNew();$policy=New-PalLoopbackObservation
    $service=Start-OwnedLocalService $node @((Join-Path $sourceRepo 'tools\package8-loopback-runtime-source.mjs'),'--approved-loopback-dom-runtime','CONTROL_ROOM') $root (Join-Path $root 'node.stdout') (Join-Path $root 'node.stderr') $environment 65536
    $owner=[long]$service.Process.Id;$ticks=[long]$service.Process.StartTime.ToUniversalTime().Ticks;$ready=$false
    $stage='OWNED_OBSERVATION'
    while(-not $service.Process.HasExited){
      if($watch.ElapsedMilliseconds -ge 65000 -or $service.OutBound.Exceeded -or $service.ErrBound.Exceeded){throw 'WORKER_LIMIT'}
      Update-TrackedDescendants $service.Tracked
      $snapshot=Read-PalLoopbackRunningSnapshot $service $watch.ElapsedMilliseconds
      if((& $policy.Observe $snapshot) -cne $true){throw 'OWNER_DENIED'}
      $decision=Get-PalLoopbackListenerDecision $snapshot.Listeners $owner ${function:Test-PalLoopbackFields} ${function:Test-PalLoopbackInteger}
      if(-not $ready -and $decision -ceq 'BOUND'){
        Require-OwnedFile (Join-Path $root 'fixture.html') 209850 'beb7327991063a7614e72a1f0cb62488a24818bbcd3e6db10539ff8c5f1850fb'
        Write-PalFixedCreateNew 'SUPERVISOR_READY' 'ONE_EXACT_BROWSER_NAVIGATION_ONLY';$ready=$true
      }
      Start-Sleep -Milliseconds 25
    }
    $exitCode=$service.Process.ExitCode;Stop-OwnedLocalService $service;$service=$null
    if((Get-Item -LiteralPath (Join-Path $root 'node.stderr')).Length -ne 0 -or
      [IO.File]::ReadAllText((Join-Path $root 'node.stdout')).Trim() -cne 'P8_LOOPBACK_SERVER_RESPONSE_CLOSED'){throw 'RUNTIME_OUTPUT'}
    $stage='INDEPENDENT_SHUTDOWN';$stopped=Read-PalLoopbackStoppedSnapshot $owner $ticks $watch.ElapsedMilliseconds
    if(-not $ready -or $exitCode -ne 0 -or (& $policy.Finish $stopped) -cne $true){throw 'SHUTDOWN_UNVERIFIED'}
    $receiptPath=Join-Path $root 'server-receipt.json';$item=Get-Item -LiteralPath $receiptPath -Force
    if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.Length -gt 8192){throw 'RECEIPT_SCOPE'}
    $receipt=[IO.File]::ReadAllText($receiptPath)|ConvertFrom-Json
    if($receipt.status -cne 'SERVER_RESPONSE_AND_CLOSE_ONLY' -or $receipt.artifactSha256 -cne $manifest.fixture.sha256 -or
      -not (Test-PalLoopbackFields $receipt.server @('claimCount','servedCount','unexpectedRequestCount','host','port','family','shutdownVerified')) -or
      -not (Test-PalLoopbackInteger $receipt.server.claimCount) -or -not (Test-PalLoopbackInteger $receipt.server.servedCount) -or
      -not (Test-PalLoopbackInteger $receipt.server.unexpectedRequestCount) -or -not (Test-PalLoopbackInteger $receipt.server.port) -or
      $receipt.server.claimCount -ne 1 -or $receipt.server.servedCount -ne 1 -or $receipt.server.unexpectedRequestCount -ne 0 -or
      $receipt.server.host -cne '127.0.0.1' -or $receipt.server.port -ne 41937 -or $receipt.server.family -cne 'IPv4' -or
      $receipt.server.shutdownVerified -isnot [bool] -or $receipt.server.shutdownVerified -cne $true){throw 'SERVER_RECEIPT'}
    Write-PalFixedCreateNew 'independent-server-receipt.json' (@{status='OWNED_SERVER_RESPONSE_AND_SHUTDOWN_ONLY';artifactSha256=$manifest.fixture.sha256;
      server=$receipt.server;elapsedMs=$watch.ElapsedMilliseconds;browserVerified=$false}|ConvertTo-Json -Depth 5 -Compress)
    $code=0;Write-Output 'P8_LOOPBACK_WORKER_SERVER_ONLY_PASS'
  }
}catch{Write-Output ('P8_LOOPBACK_FAILED|'+$stage+'|EVIDENCE_PRESERVED');$code=1
}finally{
  if($null -ne $service){try{Stop-OwnedLocalService $service}catch{$unsafe=$true;$code=97}}
  if($null -ne $lock){$lock.Dispose()}
  if($unsafe){Write-Output 'P8_LOOPBACK_SHUTDOWN_UNCERTAIN|EVIDENCE_PRESERVED'}
}
exit $code
