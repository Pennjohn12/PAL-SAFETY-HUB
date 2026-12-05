param([switch]$ProcessBoundarySelfTest, [switch]$ApprovedRegistryValidation, [switch]$ApprovedSdk14Probe, [string]$Executor)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = 'C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$workspace = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-registry-c93cb27-r2'
$workspaceParent = 'C:\Users\JVPAN\AppData\Local\Temp'
$executionLock = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-registry-c93cb27-r2.lock'
if ($ApprovedSdk14Probe) {
  $workspace = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b'
  $executionLock = 'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b.lock'
}
if (@($ProcessBoundarySelfTest,$ApprovedRegistryValidation,$ApprovedSdk14Probe).Where({ $_ }).Count -gt 1) {
  Write-Output 'P8_CURRENT_SOURCE_REGISTRY_VALIDATION_STOP|MODE_CONFLICT';exit 1
}
$python = 'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$node = 'C:\Users\JVPAN\AppData\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$reader = Join-Path $repo 'tools\package8-current-source-offline-validation.py'
$extractor = Join-Path $repo 'tools\package8-current-source-extract.py'
$runtimeCheck = Join-Path $repo 'tools\package8-current-source-runtime-check.js'
$fixture = Join-Path $repo 'tests\package8-bounded-process-fixture.js'
$sourceArchive = Join-Path $repo 'output\package8-disabled-4886cde\source.tgz'
$sourceManifest = Join-Path $repo 'PAL_CONTROL\PACKAGE_8_DISABLED_CURRENT_SOURCE_MANIFEST.json'
$pnpmArchive = Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-11.19.0.tgz'
$pnpmManifest = Join-Path $repo 'output\package8-private-toolchain-8f275be\pnpm-files.json'
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
public sealed class PalBoundedWriteStream : Stream {
  private readonly Stream inner;
  private readonly long maximum;
  private long written;
  public volatile bool Exceeded;
  public PalBoundedWriteStream(Stream target, long limit) { inner=target; maximum=limit; }
  public override bool CanRead { get { return false; } } public override bool CanSeek { get { return false; } } public override bool CanWrite { get { return true; } }
  public override long Length { get { return written; } } public override long Position { get { return written; } set { throw new NotSupportedException(); } }
  public override void Flush() { inner.Flush(); } public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
  public override void SetLength(long v) { throw new NotSupportedException(); } public override int Read(byte[] b,int o,int c) { throw new NotSupportedException(); }
  public override void Write(byte[] buffer,int offset,int count) {
    lock(this) { int allowed=(int)Math.Max(0,Math.Min((long)count,maximum-written)); if(allowed>0){inner.Write(buffer,offset,allowed);written+=allowed;} if(allowed<count)Exceeded=true; }
  }
  public override Task WriteAsync(byte[] buffer,int offset,int count,CancellationToken token) { Write(buffer,offset,count); return Task.FromResult<object>(null); }
}
'@

function Hash-Of([string]$path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() }
function Require-Absent([string]$path) {
  if ((Test-Path -LiteralPath $path) -or ((Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue) -ne $null)) { throw 'PATH_PRESENT' }
}
function Get-OwnerSid([string]$path) {
  (Get-Acl -LiteralPath $path -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}
function Require-OwnedFile([string]$path,[long]$length,[string]$hash) {
  $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if($item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or $item.Length -ne $length -or
    (Get-OwnerSid $path) -notin @($currentSid,'S-1-5-18','S-1-5-32-544') -or (Hash-Of $path) -ne $hash){throw 'FILE_PROVENANCE'}
}
function Quote-WindowsArgument([string]$value) {
  if ($value.Length -gt 0 -and $value -notmatch '[\s"]') { return $value }
  $builder=[System.Text.StringBuilder]::new();[void]$builder.Append('"');$slashes=0
  foreach($character in $value.ToCharArray()){
    if($character -eq '\'){$slashes++;continue}
    if($character -eq '"'){[void]$builder.Append(('\'*(($slashes*2)+1)));[void]$builder.Append('"');$slashes=0;continue}
    if($slashes){[void]$builder.Append(('\'*$slashes));$slashes=0};[void]$builder.Append($character)
  }
  if($slashes){[void]$builder.Append(('\'*($slashes*2)))};[void]$builder.Append('"');$builder.ToString()
}
function Resolve-Descendants([object[]]$rows,[int]$rootId) {
  $known=[System.Collections.Generic.HashSet[int]]::new();[void]$known.Add($rootId)
  $result=[System.Collections.Generic.List[int]]::new();$changed=$true
  while($changed){$changed=$false;foreach($row in $rows){$id=[int]$row.ProcessId;$parent=[int]$row.ParentProcessId
    if($known.Contains($parent)-and -not $known.Contains($id)){[void]$known.Add($id);$result.Add($id);$changed=$true}}}
  @($result)
}
function Update-TrackedDescendants([System.Collections.Generic.HashSet[int]]$tracked) {
  $rows=@(Get-CimInstance Win32_Process|Select-Object ProcessId,ParentProcessId)
  $changed=$true
  while($changed){$changed=$false;foreach($row in $rows){$id=[int]$row.ProcessId;$parent=[int]$row.ParentProcessId
    if($tracked.Contains($parent)-and -not $tracked.Contains($id)){[void]$tracked.Add($id);$changed=$true}}}
}
function Stop-ExactTree([int]$rootId,[System.Collections.Generic.HashSet[int]]$tracked=$null) {
  if($tracked -eq $null){$tracked=[System.Collections.Generic.HashSet[int]]::new()};[void]$tracked.Add($rootId);Update-TrackedDescendants $tracked
  $ids=@($tracked|Sort-Object -Descending)
  foreach($id in $ids){Stop-Process -Id $id -Force -ErrorAction SilentlyContinue}
  $deadline=[DateTime]::UtcNow.AddSeconds(15)
  do{if(@($ids|Where-Object{Get-Process -Id $_ -ErrorAction SilentlyContinue}).Count -eq 0){return};Start-Sleep -Milliseconds 100}
  while([DateTime]::UtcNow -lt $deadline)
  throw 'PROCESS_TREE_TERMINATION_FAILED'
}
function Wait-CopyTasks([object]$stdoutCopy,[object]$stderrCopy) {
  $tasks=@($stdoutCopy,$stderrCopy|Where-Object{$_ -ne $null});if($tasks.Count -eq 0){return}
  try{if(-not [System.Threading.Tasks.Task]::WaitAll($tasks,5000)){throw 'STREAM_DRAIN_FAILED'}}catch{throw 'STREAM_DRAIN_FAILED'}
}
function Invoke-BoundedCapped([string]$file,[string[]]$arguments,[string]$workingDirectory,
  [string]$stdout,[string]$stderr,[int]$timeoutMs,[long]$maximum,[hashtable]$environment,[scriptblock]$sinkProbe=$null) {
  Require-Absent $stdout;Require-Absent $stderr
  $outFile=$null;$errFile=$null;$outBound=$null;$errBound=$null;$process=$null;$outCopy=$null;$errCopy=$null
  $started=$false;$completed=$false;$drained=$false;$tracked=[System.Collections.Generic.HashSet[int]]::new()
  try{
    $outFile=[System.IO.File]::Open($stdout,'CreateNew','Write');if($sinkProbe){& $sinkProbe};$errFile=[System.IO.File]::Open($stderr,'CreateNew','Write')
    $outBound=[PalBoundedWriteStream]::new($outFile,$maximum);$errBound=[PalBoundedWriteStream]::new($errFile,$maximum)
    $info=[System.Diagnostics.ProcessStartInfo]::new($file);$info.WorkingDirectory=$workingDirectory;$info.UseShellExecute=$false
    $info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.Arguments=(($arguments|ForEach-Object{Quote-WindowsArgument $_})-join ' ');$info.EnvironmentVariables.Clear()
    foreach($name in $environment.Keys){$info.EnvironmentVariables[$name]=[string]$environment[$name]}
    $process=[System.Diagnostics.Process]::new();$process.StartInfo=$info
    if(-not $process.Start()){throw 'PROCESS_START_FAILED'};$started=$true;$null=$process.Handle;[void]$tracked.Add($process.Id)
    $outCopy=$process.StandardOutput.BaseStream.CopyToAsync($outBound);$errCopy=$process.StandardError.BaseStream.CopyToAsync($errBound)
    $timer=[System.Diagnostics.Stopwatch]::StartNew()
    while(-not $process.HasExited){
      Update-TrackedDescendants $tracked
      if($outBound.Exceeded -or $errBound.Exceeded){Stop-ExactTree $process.Id $tracked;Wait-CopyTasks $outCopy $errCopy;$drained=$true;throw 'PROCESS_OUTPUT_CAP'}
      if($timer.ElapsedMilliseconds -ge $timeoutMs){Stop-ExactTree $process.Id $tracked;Wait-CopyTasks $outCopy $errCopy;$drained=$true;throw 'PROCESS_TIMEOUT'}
      Start-Sleep -Milliseconds 25
    }
    $process.WaitForExit();$process.Refresh();$code=[int]$process.ExitCode;Wait-CopyTasks $outCopy $errCopy;$drained=$true
    if($outBound.Exceeded -or $errBound.Exceeded){throw 'PROCESS_OUTPUT_CAP'}
    Update-TrackedDescendants $tracked;$remaining=@($tracked|Where-Object{$_ -ne $process.Id -and (Get-Process -Id $_ -ErrorAction SilentlyContinue)})
    if($remaining.Count){Stop-ExactTree $process.Id $tracked;throw 'PROCESS_DESCENDANT_REMAINS'}
    $completed=$true;[pscustomobject]@{ExitCode=$code;StdoutLength=$outBound.Length;StderrLength=$errBound.Length}
  } finally {
    if($started -and -not $completed -and $process){Stop-ExactTree $process.Id $tracked;if(-not $drained){Wait-CopyTasks $outCopy $errCopy}}
    if($outBound){$outBound.Dispose()};if($errBound){$errBound.Dispose()};if($outFile){$outFile.Dispose()};if($errFile){$errFile.Dispose()};if($process){$process.Dispose()}
  }
}
function Set-ExactWorkspaceAcl([string]$path) {
  $current=[System.Security.Principal.SecurityIdentifier]::new($currentSid);$security=[System.Security.AccessControl.DirectorySecurity]::new()
  $security.SetOwner($current);$security.SetAccessRuleProtection($true,$false)
  $inheritance=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach($sidText in @($currentSid,'S-1-5-18','S-1-5-32-544')){$sid=[System.Security.Principal.SecurityIdentifier]::new($sidText)
    $rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,[System.Security.AccessControl.FileSystemRights]::FullControl,$inheritance,
      [System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow);[void]$security.AddAccessRule($rule)}
  Set-Acl -LiteralPath $path -AclObject $security -ErrorAction Stop
}
function Require-ExactWorkspaceAcl([string]$path) {
  $acl=Get-Acl -LiteralPath $path -ErrorAction Stop;$trusted=@($currentSid,'S-1-5-18','S-1-5-32-544')
  $rules=@($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
  $inheritance=[int]([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
  if($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $currentSid -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 3){throw 'WORKSPACE_ACL'}
  foreach($rule in $rules){if($rule.IdentityReference.Value -notin $trusted -or $rule.AccessControlType -ne 'Allow' -or $rule.IsInherited -or
    [int64]$rule.FileSystemRights -ne [int64][System.Security.AccessControl.FileSystemRights]::FullControl -or [int]$rule.InheritanceFlags -ne $inheritance -or
    [int]$rule.PropagationFlags -ne 0){throw 'WORKSPACE_ACL'}}
  foreach($sid in $trusted){if(@($rules|Where-Object{$_.IdentityReference.Value -eq $sid}).Count -ne 1){throw 'WORKSPACE_ACL'}}
}
function Initialize-SecureWorkspace([string]$path) {Require-Absent $path;New-Item -ItemType Directory -Path $path|Out-Null;Set-ExactWorkspaceAcl $path;Require-ExactWorkspaceAcl $path}
function Remove-ValidatedSelfTestRoot([string]$path){$item=Get-Item -LiteralPath $path -Force;if(-not $item.PSIsContainer -or $item.LinkType -ne $null -or $item.FullName -ne $path -or $item.Parent.FullName -ne $workspaceParent -or (Get-OwnerSid $path)-ne $currentSid){throw 'SELFTEST_CLEANUP'};Remove-Item -LiteralPath $path -Recurse -Force;Require-Absent $path}
function Initialize-IsolatedState([string]$root) {
  $state=Join-Path $root 'state';New-Item -ItemType Directory -Path $state|Out-Null
  foreach($name in @('home','temp','cache','store','config','pnpm-home','appdata','localappdata','xdg-cache','xdg-config','xdg-data')){New-Item -ItemType Directory -Path (Join-Path $state $name)|Out-Null}
  [System.IO.File]::WriteAllBytes((Join-Path $state 'empty.npmrc'),[byte[]]@());[System.IO.File]::WriteAllBytes((Join-Path $state 'empty-global.npmrc'),[byte[]]@())
  $state
}
function Get-IsolatedEnvironment([string]$state) {
  @{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'=$env:ComSpec;'PATH'=(Split-Path $node -Parent);'CI'='1';'HOME'=(Join-Path $state 'home');'USERPROFILE'=(Join-Path $state 'home');'TEMP'=(Join-Path $state 'temp');'TMP'=(Join-Path $state 'temp');'APPDATA'=(Join-Path $state 'appdata');'LOCALAPPDATA'=(Join-Path $state 'localappdata');'XDG_CACHE_HOME'=(Join-Path $state 'xdg-cache');'XDG_CONFIG_HOME'=(Join-Path $state 'xdg-config');'XDG_DATA_HOME'=(Join-Path $state 'xdg-data');'NO_UPDATE_NOTIFIER'='1';'npm_config_registry'='https://registry.npmjs.org/';'npm_config_userconfig'=(Join-Path $state 'empty.npmrc');'npm_config_globalconfig'=(Join-Path $state 'empty-global.npmrc');'npm_config_cache'=(Join-Path $state 'cache');'npm_config_ignore_scripts'='true';'npm_config_audit'='false';'npm_config_fund'='false';'npm_config_update_notifier'='false';'npm_config_verify_store_integrity'='true';'PNPM_HOME'=(Join-Path $state 'pnpm-home');'GCLOUD_PROJECT'='demo-pal-package8-registry-validation';'FIREBASE_CONFIG'='{"projectId":"demo-pal-package8-registry-validation"}';'PAL_EMPLOYEE_LINK_ACTIVATION_MODE'='disabled';'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'}
}
function Get-Sdk14Candidate([string]$packageJson,[string]$workspaceYaml) {
  $package=$packageJson|ConvertFrom-Json
  if(@($package.dependencies.PSObject.Properties).Count -ne 3 -or $package.dependencies.'firebase-admin' -ne '12.7.0' -or $package.dependencies.'firebase-functions' -ne '6.6.0' -or $package.dependencies.'@google-cloud/functions-framework' -ne '5.0.5'){throw 'SDK14_BASELINE'}
  if($package.engines.node -ne '22' -or $package.engines.pnpm -ne '11.19.0'){throw 'SDK14_BASELINE'}
  $baselineWorkspace=$workspaceYaml.Replace("`r`n","`n")
  if($baselineWorkspace.Trim() -cne "packages:`n  - .`n`noverrides:`n  qs: 6.16.0`n  uuid: 11.1.1"){throw 'SDK14_WORKSPACE_BASELINE'}
  $package.dependencies.'firebase-admin'='14.5.0';$package.dependencies.'firebase-functions'='7.4.0'
  [pscustomobject]@{PackageJson=($package|ConvertTo-Json -Depth 10)+"`n";WorkspaceYaml=$baselineWorkspace.TrimEnd()+"`n  fast-uri: 3.1.8`n  '@grpc/grpc-js': 1.14.5`n  proxy-addr: 2.0.8`n"}
}

$minimalEnvironment=@{'SystemRoot'=$env:SystemRoot;'WINDIR'=$env:WINDIR;'ComSpec'=$env:ComSpec;'PATH'=(Split-Path $node -Parent);'CI'='1'}

if(($ProcessBoundarySelfTest -or $ApprovedRegistryValidation -or $ApprovedSdk14Probe) -and $Executor -ne 'CONTROL_ROOM'){Write-Output 'P8_CURRENT_SOURCE_REGISTRY_VALIDATION_STOP|EXECUTOR_IDENTITY';exit 1}
if($ProcessBoundarySelfTest){
  $root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-bounded-process-selftest-5f171da'
  $extractRoot=$workspace;$rootCreated=$false;$extractCreated=$false;$selfStage='INITIALIZE'
  try{
    Initialize-SecureWorkspace $root;$rootCreated=$true
    foreach($case in @(@('timeout','PROCESS_TIMEOUT',1500,4096),@('output','PROCESS_OUTPUT_CAP',10000,1024),@('orphan','PROCESS_DESCENDANT_REMAINS',10000,4096))){
      $mode=$case[0];$expected=$case[1];$pidFile=Join-Path $root "$mode.pids";$out=Join-Path $root "$mode.stdout";$err=Join-Path $root "$mode.stderr"
      $selfStage=$mode.ToUpperInvariant()+'_INVOKE'
      try{$null=Invoke-BoundedCapped $node @($fixture,$mode,$pidFile) $root $out $err ([int]$case[2]) ([long]$case[3]) $minimalEnvironment;throw 'SELFTEST_EXPECTED_FAILURE'}
      catch{if($_.Exception.Message -ne $expected){throw}}
      $selfStage=$mode.ToUpperInvariant()+'_VERIFY'
      $pids=@(Get-Content -LiteralPath $pidFile|ForEach-Object{[int]$_});if($pids.Count -ne 2 -or @($pids|Where-Object{Get-Process -Id $_ -ErrorAction SilentlyContinue}).Count -ne 0){throw 'SELFTEST_PROCESS_REMAINS'}
      if((Get-Item $out).Length -gt [long]$case[3] -or (Get-Item $err).Length -gt [long]$case[3]){throw 'SELFTEST_OUTPUT_CAP'}
    }
    $selfStage='SINK_SETUP';$sinkOut=Join-Path $root 'sink.stdout';$sinkErr=Join-Path $root 'sink.stderr';$sinkFailed=$false
    try{$null=Invoke-BoundedCapped $node @('--version') $root $sinkOut $sinkErr 10000 128 $minimalEnvironment {[System.IO.File]::WriteAllText($sinkErr,'occupied')}}catch{$sinkFailed=$true}
    if(-not $sinkFailed){throw 'SELFTEST_SINK_SETUP'}
    foreach($path in @($sinkOut,$sinkErr)){$handle=[System.IO.File]::Open($path,'Open','ReadWrite','None');$handle.Dispose();Remove-Item -LiteralPath $path -Force}
    $selfStage='EXTRACTION_COMPOSITION';Initialize-SecureWorkspace $extractRoot;$extractCreated=$true;$selfState=Initialize-IsolatedState $extractRoot;$selfEnvironment=Get-IsolatedEnvironment $selfState
    $extractOut=Join-Path $extractRoot 'extract.stdout';$extractErr=Join-Path $extractRoot 'extract.stderr'
    $result=Invoke-BoundedCapped $python @($extractor,'--approved-secured-extraction') $extractRoot $extractOut $extractErr 60000 1024 $minimalEnvironment
    if($result.ExitCode -ne 0 -or (Get-Content $extractOut -Raw).Trim() -ne 'P8_CURRENT_SOURCE_SECURED_EXTRACTION_PASS' -or $result.StderrLength -ne 0){throw 'SELFTEST_EXTRACTION'}
    $payload=Join-Path $extractRoot 'payload';$source=Join-Path $payload 'source';$tool=Join-Path $payload 'tools\pnpm';$entry=Join-Path $tool 'bin\pnpm.mjs'
    if(@(Get-ChildItem -LiteralPath $source -Recurse -File).Count -ne 18 -or @(Get-ChildItem -LiteralPath $tool -Recurse -File).Count -ne 891){throw 'SELFTEST_EXTRACTION_COUNTS'}
    $nodeOut=Join-Path $extractRoot 'node-version.stdout';$nodeErr=Join-Path $extractRoot 'node-version.stderr';$pnpmOut=Join-Path $extractRoot 'pnpm-version.stdout';$pnpmErr=Join-Path $extractRoot 'pnpm-version.stderr'
    $result=Invoke-BoundedCapped $node @('--version') $extractRoot $nodeOut $nodeErr 10000 128 $selfEnvironment
    if($result.ExitCode -ne 0 -or (Get-Content $nodeOut -Raw).Trim() -ne 'v22.23.2' -or $result.StderrLength -ne 0){throw 'SELFTEST_NODE_VERSION'}
    $result=Invoke-BoundedCapped $node @($entry,'--version') $extractRoot $pnpmOut $pnpmErr 15000 128 $selfEnvironment
    if($result.ExitCode -ne 0 -or (Get-Content $pnpmOut -Raw).Trim() -ne '11.19.0' -or $result.StderrLength -ne 0){throw 'SELFTEST_PNPM_VERSION'}
    foreach($path in @($selfState,$extractOut,$extractErr,$nodeOut,$nodeErr,$pnpmOut,$pnpmErr)){if(-not (Test-Path -LiteralPath $path)){throw 'SELFTEST_PRESERVATION'}}
    $selfStage='CLEANUP'
    Remove-ValidatedSelfTestRoot $extractRoot;Remove-ValidatedSelfTestRoot $root;Write-Output 'P8_CURRENT_SOURCE_PROCESS_BOUNDARY_SELFTEST_PASS';exit 0
  } catch {
    $selfReason=if($_.Exception.Message -in @('PROCESS_TIMEOUT','PROCESS_OUTPUT_CAP','PROCESS_DESCENDANT_REMAINS','PROCESS_TREE_TERMINATION_FAILED','STREAM_DRAIN_FAILED','SELFTEST_EXPECTED_FAILURE','SELFTEST_PROCESS_REMAINS','SELFTEST_OUTPUT_CAP','SELFTEST_SINK_SETUP','SELFTEST_EXTRACTION','SELFTEST_EXTRACTION_COUNTS','SELFTEST_NODE_VERSION','SELFTEST_PNPM_VERSION','SELFTEST_PRESERVATION')){$_.Exception.Message}else{'UNKNOWN'}
    if($extractCreated -and (Test-Path -LiteralPath $extractRoot)){Remove-ValidatedSelfTestRoot $extractRoot}
    if($rootCreated -and (Test-Path -LiteralPath $root)){Remove-ValidatedSelfTestRoot $root}
    Write-Output ('P8_CURRENT_SOURCE_PROCESS_BOUNDARY_SELFTEST_FAIL|'+$selfStage+'|'+$selfReason);exit 1
  }
}

if(-not ($ApprovedRegistryValidation -or $ApprovedSdk14Probe)){Write-Output 'P8_CURRENT_SOURCE_REGISTRY_VALIDATION_STOP|APPROVAL_ARGUMENT';exit 1}
$executionLockHandle=$null
$stage='PROVENANCE'
try{
  Require-Absent $executionLock;$executionLockHandle=[System.IO.File]::Open($executionLock,'CreateNew','ReadWrite','None')
  $lockBytes=[System.Text.Encoding]::ASCII.GetBytes("CONTROL_ROOM`n");$executionLockHandle.Write($lockBytes,0,$lockBytes.Length);$executionLockHandle.Flush($true)
  Require-OwnedFile $python 107312 'b847bb9f4e48c19f585c8bf7d8b355f3f8c6d2125717ece9c9d7e16fb9f09de8'
  Require-OwnedFile $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-OwnedFile $reader 11237 '49b6335c21cf94cb341c0efdfe51fef564dd4dc94d9d1a00c5d7a23ccbac2248'
  Require-OwnedFile $extractor 3113 '4d2e443111aba7832a0e977c99f8ed1444bbb50b1abf543edc777ef08f3c652a'
  Require-OwnedFile $runtimeCheck 2192 '733c0ffe2ed9272e066eaf6401f2ff69668054d82642a6ee7f6b674d87e16943'
  Require-OwnedFile $fixture 849 '43efd0380827c1ed8b58839e24eaa2a4669da96867e797074240ab95e6ed2814'
  Require-OwnedFile $sourceArchive 47520 '0a266214c79599a0ee6ac239f6b45905bd3a60d60a6b751b0cb734389a666344'
  Require-OwnedFile $sourceManifest 4760 '62c3e2eb1013ac2b9fce03ee28eb481738c6f3bb1c21b5ca20e53752770348e0'
  Require-OwnedFile $pnpmArchive 8776044 'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'
  Require-OwnedFile $pnpmManifest 130612 '2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'
  $lock=Get-Content -LiteralPath (Join-Path $repo 'functions-employee-link\pnpm-lock.yaml') -Raw
  if($lock -match 'https?://|tarball:' -or ([regex]::Matches($lock,'resolution: \{integrity: sha512-')).Count -ne 301){throw 'LOCK_SCOPE'}
  Initialize-SecureWorkspace $workspace
  $state=Initialize-IsolatedState $workspace;$fixedEnvironment=Get-IsolatedEnvironment $state
  if($ApprovedSdk14Probe){$fixedEnvironment['npm_config_fetch_retries']='0'}
  $stage='EXTRACT';$extractOut=Join-Path $workspace 'extract.stdout';$extractErr=Join-Path $workspace 'extract.stderr'
  $extractArguments=@($extractor,'--approved-secured-extraction');if($ApprovedSdk14Probe){$extractArguments+= '--sdk14-probe'}
  $result=Invoke-BoundedCapped $python $extractArguments $workspace $extractOut $extractErr 60000 1024 $fixedEnvironment
  if($result.ExitCode -ne 0 -or (Get-Content $extractOut -Raw) -ne "P8_CURRENT_SOURCE_SECURED_EXTRACTION_PASS`r`n" -or $result.StderrLength -ne 0){throw 'EXTRACT'}
  $functions=Join-Path $workspace 'payload\source\functions-employee-link';$entry=Join-Path $workspace 'payload\tools\pnpm\bin\pnpm.mjs'
  $stage='TOOL_VERSIONS';$nodeVersionOut=Join-Path $workspace 'node-version.stdout';$nodeVersionErr=Join-Path $workspace 'node-version.stderr'
  $result=Invoke-BoundedCapped $node @('--version') $workspace $nodeVersionOut $nodeVersionErr 10000 128 $fixedEnvironment
  if($result.ExitCode -ne 0 -or (Get-Content $nodeVersionOut -Raw).Trim() -ne 'v22.23.2' -or $result.StderrLength -ne 0){throw 'TOOL_VERSIONS'}
  $pnpmVersionOut=Join-Path $workspace 'pnpm-version.stdout';$pnpmVersionErr=Join-Path $workspace 'pnpm-version.stderr'
  $result=Invoke-BoundedCapped $node @($entry,'--version') $workspace $pnpmVersionOut $pnpmVersionErr 15000 128 $fixedEnvironment
  if($result.ExitCode -ne 0 -or (Get-Content $pnpmVersionOut -Raw).Trim() -ne '11.19.0' -or $result.StderrLength -ne 0){throw 'TOOL_VERSIONS'}
  if($ApprovedSdk14Probe){
    $stage='SDK14_CANDIDATE'
    $packageFile=Join-Path $functions 'package.json';$workspaceFile=Join-Path $functions 'pnpm-workspace.yaml'
    $candidate=Get-Sdk14Candidate ([IO.File]::ReadAllText($packageFile)) ([IO.File]::ReadAllText($workspaceFile))
    [IO.File]::WriteAllText($packageFile,$candidate.PackageJson,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($workspaceFile,$candidate.WorkspaceYaml,[Text.UTF8Encoding]::new($false))
    $stage='SDK14_LOCK_RESOLUTION'
    $resolveOut=Join-Path $workspace 'resolve.stdout';$resolveErr=Join-Path $workspace 'resolve.stderr'
    $result=Invoke-BoundedCapped $node @($entry,'install','--lockfile-only','--no-frozen-lockfile','--ignore-scripts','--prod','--strict-peer-dependencies','--registry','https://registry.npmjs.org/','--store-dir',(Join-Path $state 'store'),'--cache-dir',(Join-Path $state 'cache'),'--dir',$functions) $workspace $resolveOut $resolveErr 300000 2097152 $fixedEnvironment
    if($result.ExitCode -ne 0){throw 'SDK14_LOCK_RESOLUTION'}
    $candidateLock=[IO.File]::ReadAllText((Join-Path $functions 'pnpm-lock.yaml'))
    if($candidateLock -match 'https?://|tarball:|node-forge' -or -not $candidateLock.StartsWith("lockfileVersion: '9.0'")){throw 'SDK14_LOCK_SCOPE'}
    foreach($requiredPackage in @('firebase-admin@14.5.0:','firebase-functions@7.4.0:','fast-uri@3.1.8:','@grpc/grpc-js@1.14.5','proxy-addr@2.0.8:')){if(-not $candidateLock.Contains($requiredPackage)){throw 'SDK14_LOCK_VERSIONS'}}
    $integrityCount=([regex]::Matches($candidateLock,'resolution: \{integrity: sha512-')).Count
    if($integrityCount -lt 1 -or $integrityCount -gt 700 -or ([regex]::Matches($candidateLock,'(?m)^\s+resolution:')).Count -ne $integrityCount){throw 'SDK14_LOCK_INTEGRITY'}
    $candidateReceipt=@{scope='ISOLATED_PROBE_NOT_ADOPTED';packageSha256=(Hash-Of $packageFile);workspaceSha256=(Hash-Of $workspaceFile);lockSha256=(Hash-Of (Join-Path $functions 'pnpm-lock.yaml'));resolutions=$integrityCount}
    [IO.File]::WriteAllText((Join-Path $workspace 'candidate-manifest.json'),($candidateReceipt|ConvertTo-Json)+"`n",[Text.UTF8Encoding]::new($false))
  }
  $stage='REGISTRY_INSTALL';$installOut=Join-Path $workspace 'install.stdout';$installErr=Join-Path $workspace 'install.stderr'
  $result=Invoke-BoundedCapped $node @($entry,'install','--frozen-lockfile','--ignore-scripts','--prod','--registry','https://registry.npmjs.org/','--store-dir',(Join-Path $state 'store'),'--cache-dir',(Join-Path $state 'cache'),'--dir',$functions) $workspace $installOut $installErr 300000 2097152 $fixedEnvironment
  if($result.ExitCode -ne 0){throw 'REGISTRY_INSTALL'}
  $stage='DEPENDENCY_CLOSURE'
  $expectedDependencies=if($ApprovedSdk14Probe){@(@('@google-cloud\functions-framework','5.0.5'),@('firebase-admin','14.5.0'),@('firebase-functions','7.4.0'))}else{@(@('@google-cloud\functions-framework','5.0.5'),@('firebase-admin','12.7.0'),@('firebase-functions','6.6.0'))}
  foreach($dependency in $expectedDependencies){
    $packagePath=Join-Path (Join-Path $functions 'node_modules') (Join-Path $dependency[0] 'package.json')
    $resolved=(Resolve-Path -LiteralPath $packagePath -ErrorAction Stop).Path
    if(-not $resolved.StartsWith($workspace+'\',[System.StringComparison]::OrdinalIgnoreCase) -or (Get-Content -LiteralPath $packagePath -Raw|ConvertFrom-Json).version -ne $dependency[1]){throw 'DEPENDENCY_CLOSURE'}
  }
  $stage='SYNTAX';$syntaxIndex=0
  foreach($file in Get-ChildItem -LiteralPath $functions -Filter '*.js' -File){
    $syntaxIndex++;$syntaxOut=Join-Path $workspace ("syntax-{0:D2}.stdout" -f $syntaxIndex);$syntaxErr=Join-Path $workspace ("syntax-{0:D2}.stderr" -f $syntaxIndex)
    $result=Invoke-BoundedCapped $node @('--check',$file.FullName) $workspace $syntaxOut $syntaxErr 15000 1024 $fixedEnvironment
    if($result.ExitCode -ne 0 -or $result.StderrLength -ne 0){throw 'SYNTAX'}
  }
  Copy-Item -LiteralPath $runtimeCheck -Destination (Join-Path $functions 'package8-current-source-runtime-check.js')
  $stage='RUNTIME_CHECK';$runOut=Join-Path $workspace 'runtime.stdout';$runErr=Join-Path $workspace 'runtime.stderr'
  $result=Invoke-BoundedCapped $node @('package8-current-source-runtime-check.js') $functions $runOut $runErr 45000 1024 $fixedEnvironment
  if($result.ExitCode -ne 0 -or (Get-Content $runOut -Raw) -ne "P8_CURRENT_SOURCE_RUNTIME_CHECK_PASS`n" -or $result.StderrLength -ne 0){throw 'RUNTIME_CHECK'}
  $stage='PROD_AUDIT';$auditOut=Join-Path $workspace 'audit.json';$auditErr=Join-Path $workspace 'audit.stderr'
  $auditEnvironment=$fixedEnvironment.Clone();$auditEnvironment['npm_config_audit']='true'
  $result=Invoke-BoundedCapped $node @($entry,'audit','--prod','--json','--registry','https://registry.npmjs.org/','--dir',$functions) $workspace $auditOut $auditErr 90000 2097152 $auditEnvironment
  if($result.ExitCode -ne 0 -or $result.StderrLength -ne 0){throw 'PROD_AUDIT'}
  $audit=Get-Content -LiteralPath $auditOut -Raw|ConvertFrom-Json
  $severityNames=@($audit.metadata.vulnerabilities.PSObject.Properties.Name|Sort-Object)
  if(($severityNames -join ',') -cne 'critical,high,info,low,moderate'){throw 'PROD_AUDIT'}
  $values=@($audit.metadata.vulnerabilities.PSObject.Properties.Value)
  if(@($values|Where-Object{($_ -isnot [int] -and $_ -isnot [long]) -or $_ -ne 0}).Count -ne 0 -or @($audit.advisories.PSObject.Properties).Count -ne 0){throw 'PROD_AUDIT'}
  Require-ExactWorkspaceAcl $workspace
  if($ApprovedSdk14Probe){Write-Output 'P8_CURRENT_SOURCE_SDK14_PROBE_PASS'}else{Write-Output 'P8_CURRENT_SOURCE_REGISTRY_VALIDATION_PASS'};Write-Output 'P8_CURRENT_SOURCE_WORKSPACE_PRESERVED';exit 0
} catch {
  Write-Output ('P8_CURRENT_SOURCE_REGISTRY_VALIDATION_STOP|'+$stage);if(Test-Path -LiteralPath $workspace){Write-Output 'P8_CURRENT_SOURCE_WORKSPACE_PRESERVED'};exit 1
}
