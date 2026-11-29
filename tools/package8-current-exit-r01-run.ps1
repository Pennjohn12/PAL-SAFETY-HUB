# SOURCE PREPARATION ONLY. Invocation consumes one exact approval, including failure.
# No preparation/probe switch. Exit helper only; no SDK, backend, network, inherited credentials or deletion.
param([switch]$ApprovedCurrentExit,
  [string]$Executor='', [string]$ExpectedSourceHash='', [string]$PlanFile='', [string]$PlanSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedCurrentExit -or $Executor -cne 'JR' -or
  $ExpectedSourceHash -cnotmatch '\A[a-f0-9]{64}\z' -or $PlanSha256 -cnotmatch '\A[a-f0-9]{64}\z'){
  Write-Output 'P8_LOCAL_STOP|EXACT_APPROVAL_REQUIRED';exit 1
}
$repo='C:\Users\JVPAN\OneDrive\Documents\GitHub\PAL-SAFETY-HUB'
$root='C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-exit-r01'
$node='C:\Users\JVPAN\AppData\Local\Packages\OpenAI.Codex_2p2nqsd0c76g0\LocalCache\Local\PAL-Security-Tools\node-v22.23.2\node-v22.23.2-win-x64\node.exe'
$console='C:\Windows\System32\conhost.exe'
$pwsh='C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
$entry=Join-Path $repo 'tools\package8-current-exit-r01-witness.mjs'
$clock=[Diagnostics.Stopwatch]::StartNew();$job=$null;$process=$null;$outTask=$null;$errTask=$null;$code=1;$stage='PREFLIGHT';$workspaceOwned=$false;$runtimeIdentities=@{};$retainedIdentities=[Collections.Generic.List[object]]::new();$latchedInternalPort=0;$listenersRechecked=$false;$seen=$null
# Read-only metadata validation definitions; never dot-source this executable supervisor.
# CLOUD tags are allowed only within this exact OneDrive tree, never cache/Temp/runtime.
function Get-P8PathMetadata([string]$Path) {
  if(-not ('P8CloudPathMetadata' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public sealed class P8CloudPathMetadata {
 public uint Attributes;public uint Tag;public string Canonical;
 [StructLayout(LayoutKind.Sequential)] struct AttributeTag {public uint Attributes;public uint Tag;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int info,out AttributeTag data,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder name,uint size,uint flags);
 public static P8CloudPathMetadata Read(string path) {
  // READ_ATTRIBUTES only; OPEN_REPARSE_POINT + BACKUP_SEMANTICS + OPEN_NO_RECALL.
  // No file-content read, hydration request, write or reparse traversal at leaf.
  using(var handle=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02300000,IntPtr.Zero)) {
   if(handle.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());
   AttributeTag data;if(!GetFileInformationByHandleEx(handle,9,out data,8))throw new Win32Exception(Marshal.GetLastWin32Error());
   var name=new StringBuilder(32768);uint count=GetFinalPathNameByHandleW(handle,name,(uint)name.Capacity,0);
   if(count==0)throw new Win32Exception(Marshal.GetLastWin32Error());if(count>=name.Capacity)throw new Exception("P8_PATH_CANONICAL_CAP");
   return new P8CloudPathMetadata{Attributes=data.Attributes,Tag=data.Tag,Canonical=name.ToString()};
  }
 }
}
'@
  }
  return [P8CloudPathMetadata]::Read($Path)
}
function Assert-P8PathComponent([string]$Path,$Metadata,[bool]$AllowCloud) {
  $expected=[IO.Path]::GetFullPath($Path)
  $canonical=[string]$Metadata.Canonical
  if($canonical.StartsWith('\\?\')){$canonical=$canonical.Substring(4)}
  if(-not [string]::Equals($expected,$canonical,[StringComparison]::OrdinalIgnoreCase)){throw 'P8_PATH_CANONICAL_MISMATCH'}
  $attrs=[uint32]$Metadata.Attributes;$tag=[uint32]$Metadata.Tag
  # OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: no network hydration permitted.
  if(($attrs -band 0x00441000) -ne 0){throw 'P8_PATH_NOT_HYDRATED'}
  if(($attrs -band 0x400) -ne 0){
    $cloudBase=[uint32]2415919130 # 0x9000001a, Microsoft non-name-surrogate CLOUD.
    $cloudMask=[uint32]4294905855 # 0xffff0fff; only documented CLOUD_1..CLOUD_F variant bits.
    if(-not $AllowCloud -or ($tag -band $cloudMask) -ne $cloudBase){throw 'P8_PATH_REPARSE_DENIED'}
  } elseif($tag -ne 0){throw 'P8_PATH_TAG_WITHOUT_REPARSE'}
}
function Assert-P8LocalHydratedPath([string]$Path,[scriptblock]$ReadMetadata={param($p)Get-P8PathMetadata $p}) {
  if(-not [IO.Path]::IsPathFullyQualified($Path) -or $Path -match '^\\\\' -or $Path -match '^[^:]+:.*:'){throw 'P8_PATH_FORM'}
  $full=[IO.Path]::GetFullPath($Path)
  $oneDrive='C:\Users\JVPAN\OneDrive'
  $inTree=[string]::Equals($full,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase)
  # Walk top-down. Never open a child until every parent is proved nonredirecting.
  $parts=[Collections.Generic.List[string]]::new();$cursor=$full
  while($cursor){$parts.Add($cursor);$parent=[IO.Path]::GetDirectoryName($cursor);if($parent -ceq $cursor){break};$cursor=$parent}
  for($index=$parts.Count-1;$index -ge 0;$index--){
    $component=$parts[$index]
    $cloud=$inTree -and ([string]::Equals($component,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $component.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase))
    Assert-P8PathComponent $component (& $ReadMetadata $component) $cloud
  }
  return $full
}

function Require-PlainPath([string]$name){return Assert-P8LocalHydratedPath $name}
function Require-Pin([string]$name,[long]$bytes,[string]$hash){
  if($clock.ElapsedMilliseconds -ge 20000){throw 'SUPERVISOR_TIMEOUT'}
  $full=Require-PlainPath $name;$item=Get-Item -LiteralPath $full -Force
  if($item.PSIsContainer -or $item.Length -ne $bytes -or (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'PIN_MISMATCH'}
}
function Write-NewText([string]$name,[string]$value){
  $stream=[IO.File]::Open($name,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
  try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($value);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
$stdout=$null;$stderr=$null;$go=$false;$naturalExit=$false;$jobEmpty=$false;$hostIdentity=$null;$helperCount=0
$seen=[Collections.Generic.HashSet[int]]::new()
try{
  $null=Require-PlainPath $PSCommandPath
  if($PSCommandPath -ine (Join-Path $repo 'tools\package8-current-exit-r01-run.ps1') -or (Get-FileHash -LiteralPath $PSCommandPath).Hash.ToLowerInvariant() -cne $ExpectedSourceHash){throw 'SUPERVISOR_PIN'}
  Require-Pin $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
  Require-Pin $pwsh 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  Require-Pin $console 1003520 'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11'
  if([Environment]::ProcessPath -cne $pwsh){throw 'POWERSHELL_HOST'}
  $PlanFile=Require-PlainPath $PlanFile
  if((Get-Item -LiteralPath $PlanFile).Length -gt 1048576 -or (Get-FileHash -LiteralPath $PlanFile).Hash.ToLowerInvariant() -cne $PlanSha256){throw 'PLAN_PIN'}
  $plan=[IO.File]::ReadAllText($PlanFile)|ConvertFrom-Json
  if($plan.schemaVersion -ne 1 -or $plan.executionAttempt -cne 'current-exit-r01' -or $plan.executionSupervisor -cne 'tools/package8-current-exit-r01-run.ps1' -or $plan.executor -cne 'JR' -or $plan.root -cne $root.Replace('\','/') -or $plan.node -cne $node.Replace('\','/') -or $plan.powershell -cne $pwsh.Replace('\','/') -or $plan.supervisorMs -ne 30000 -or $plan.hostMs -ne 10000 -or $plan.fixture.records -ne 0 -or $plan.fixture.cases -ne 1 -or $plan.maximumRuntimeProcesses -ne 1 -or $plan.maximumConsoleHelpers -ne 1 -or $plan.stdoutBytes -ne 65536 -or $plan.stderrBytes -ne 65536 -or $plan.automaticRetries -ne 0 -or $plan.qualification -cne 'EXIT_HELPER_WITH_REFERENCED_TIMER_ONLY_NOT_R03_NATIVE_HOST' -or $plan.expectedStdout -cne "P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP`n" -or $plan.cleanup -cne 'NONE_RETAIN_LOCAL_EVIDENCE' -or $plan.files.Count -lt 5 -or $plan.files.Count -gt 100){throw 'PLAN_SCOPE'}
  $pinPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($pin in $plan.files){if(-not $pinPaths.Add($pin.path)){throw 'DUPLICATE_PIN'};Require-Pin $pin.path $pin.bytes $pin.sha256}
  foreach($p in @($entry,$PSCommandPath,$node,$pwsh,$console,(Join-Path $repo 'tools/package8-current-exit-r01-helper.mjs'))){if(-not $pinPaths.Contains($p.Replace('\','/'))){throw 'REQUIRED_PIN'}}
  if(Test-Path -LiteralPath $root){throw 'ROOT_OCCUPIED'}
  $null=Require-PlainPath (Split-Path $root -Parent)
  $stage='FRESH_WORKSPACE'
  $null=New-Item -ItemType Directory -Path $root -ErrorAction Stop
  $workspaceOwned=$true
  $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
  $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User;$acl.SetOwner($owner)
  foreach($sid in @($owner,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
  }
  Set-Acl -LiteralPath $root -AclObject $acl
  $observedAcl=Get-Acl -LiteralPath $root
  if(-not $observedAcl.AreAccessRulesProtected -or $observedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $owner.Value){throw 'ROOT_OWNER_ACL'}
  $observedRules=@($observedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  $expectedSids=@($owner.Value,'S-1-5-18','S-1-5-32-544')
  if($observedRules.Count -ne 3){throw 'ROOT_ACL_COUNT'}
  foreach($rule in $observedRules){
    if($rule.IsInherited -or $rule.IdentityReference.Value -cnotin $expectedSids -or
      $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
      $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
      $rule.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or
      $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){throw 'ROOT_ACL_RULE'}
  }
  if(@($observedRules|ForEach-Object{$_.IdentityReference.Value}|Select-Object -Unique).Count -ne 3){throw 'ROOT_ACL_DUPLICATE'}
  Write-NewText (Join-Path $root 'RUN_STARTED') ([DateTime]::UtcNow.ToString('o'))
  foreach($d in @('home','temp','appdata','localappdata')){$null=[IO.Directory]::CreateDirectory((Join-Path $root $d))}
  Write-NewText (Join-Path $root 'approved-plan.json') ([IO.File]::ReadAllText($PlanFile))
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
public sealed class P8OwnedProcessIdentity : IDisposable {
 [StructLayout(LayoutKind.Sequential)] struct BasicInformation {public IntPtr ExitStatus,PebBaseAddress,AffinityMask,BasePriority,UniqueProcessId,InheritedFromUniqueProcessId;}
 [DllImport("kernel32.dll",SetLastError=true)] static extern SafeProcessHandle OpenProcess(uint access,bool inherit,uint id);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(SafeProcessHandle process,IntPtr job,out bool result);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,System.Text.StringBuilder name,ref uint size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(SafeProcessHandle process,out long created,out long exited,out long kernel,out long user);
 [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(SafeProcessHandle process,int kind,out BasicInformation data,int size,out int returned);
 internal SafeProcessHandle Handle;
 public int ProcessId;public int ParentProcessId;public bool InJob;public string Image;public long CreationFileTimeUtc;public string Error;
 internal P8OwnedProcessIdentity(int id,IntPtr job) {
  ProcessId=id;Handle=OpenProcess(0x1400,false,checked((uint)id));
  if(Handle.IsInvalid){Error="OPEN_PROCESS_"+Marshal.GetLastWin32Error();return;}
  bool member;if(!IsProcessInJob(Handle,job,out member)){Error="JOB_MEMBERSHIP_"+Marshal.GetLastWin32Error();return;}
  InJob=member;if(!member){Error="NOT_IN_EXACT_JOB";return;}
  // Query image/time only after membership on this retained kernel handle.
  var image=new System.Text.StringBuilder(32768);uint size=(uint)image.Capacity;
  if(!QueryFullProcessImageNameW(Handle,0,image,ref size)){Error="QUERY_IMAGE_"+Marshal.GetLastWin32Error();return;}
  Image=image.ToString();long created,exited,kernel,user;
  if(!GetProcessTimes(Handle,out created,out exited,out kernel,out user)){Error="QUERY_TIMES_"+Marshal.GetLastWin32Error();return;}
  CreationFileTimeUtc=created;
  BasicInformation basic;int returned;int status=NtQueryInformationProcess(Handle,0,out basic,Marshal.SizeOf(typeof(BasicInformation)),out returned);
  if(status!=0){Error="QUERY_PARENT_NTSTATUS_"+status;return;}
  if(basic.UniqueProcessId.ToInt64()!=id){Error="KERNEL_PID_MISMATCH";return;}
  ParentProcessId=checked((int)basic.InheritedFromUniqueProcessId.ToInt64());
 }
 internal bool Validate(IntPtr job){bool member;long created,exited,kernel,user;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member&&GetProcessTimes(Handle,out created,out exited,out kernel,out user)&&created==CreationFileTimeUtc&&exited==0;}
 public void Dispose(){if(Handle!=null){Handle.Dispose();Handle=null;}}
}
public sealed class P8RulesJob : IDisposable {
 [StructLayout(LayoutKind.Sequential)] struct BasicLimits {public long PerProcess,PerJob;public uint Flags;public UIntPtr Min,Max;public uint Active;public UIntPtr Affinity;public uint Priority,Scheduling;}
 [StructLayout(LayoutKind.Sequential)] struct IoCounters {public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
 [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {public BasicLimits Basic;public IoCounters Io;public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
 [StructLayout(LayoutKind.Sequential)] struct Accounting {public long User,Kernel,PeriodUser,PeriodKernel;public uint Faults,Total,Active,Terminated;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attributes,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int type,IntPtr value,uint length);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,IntPtr value,uint length,IntPtr returned);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 IntPtr handle;
 public P8RulesJob(){handle=CreateJobObject(IntPtr.Zero,null);if(handle==IntPtr.Zero)throw new Exception("JOB_CREATE");
  var limits=new ExtendedLimits();limits.Basic.Flags=0x2000; // KILL_ON_JOB_CLOSE; no breakaway.
  int size=Marshal.SizeOf(limits);IntPtr p=Marshal.AllocHGlobal(size);try{Marshal.StructureToPtr(limits,p,false);if(!SetInformationJobObject(handle,9,p,(uint)size))throw new Exception("JOB_LIMIT");}finally{Marshal.FreeHGlobal(p);}}
 public void Assign(IntPtr process){if(!AssignProcessToJobObject(handle,process))throw new Exception("JOB_ASSIGN");}
 public P8OwnedProcessIdentity Observe(int id){return new P8OwnedProcessIdentity(id,handle);}
 public bool StillOwns(P8OwnedProcessIdentity identity){return identity.Validate(handle);}
 public uint Active(){int size=Marshal.SizeOf(typeof(Accounting));IntPtr p=Marshal.AllocHGlobal(size);try{if(!QueryInformationJobObject(handle,1,p,(uint)size,IntPtr.Zero))throw new Exception("JOB_QUERY");return Marshal.PtrToStructure<Accounting>(p).Active;}finally{Marshal.FreeHGlobal(p);}}
 public int[] Pids(){int size=8+IntPtr.Size*32;IntPtr p=Marshal.AllocHGlobal(size);try{if(!QueryInformationJobObject(handle,3,p,(uint)size,IntPtr.Zero))throw new Exception("JOB_PID_QUERY");int count=Marshal.ReadInt32(p,4);if(count<0||count>32)throw new Exception("JOB_PID_CAP");var result=new int[count];for(int i=0;i<count;i++)result[i]=checked((int)Marshal.ReadIntPtr(p,8+i*IntPtr.Size).ToInt64());return result;}finally{Marshal.FreeHGlobal(p);}}
 public void Stop(){if(!TerminateJobObject(handle,97))throw new Exception("JOB_TERMINATE");}
 public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
}
public sealed class P8CappedStream {
 public volatile bool Exceeded;public long Bytes;
 public async Task Copy(Stream input,string path){using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){byte[] buffer=new byte[8192];int count;while((count=await input.ReadAsync(buffer,0,buffer.Length))>0){if(Bytes+count>65536){Exceeded=true;return;}await output.WriteAsync(buffer,0,count);Bytes+=count;}await output.FlushAsync();}}
}
'@
  $job=[P8RulesJob]::new();$stage='HOST'
  $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$node;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.WorkingDirectory=$root
  $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
  foreach($arg in @($entry,(Join-Path $root 'approved-plan.json'),$PlanSha256)){$info.ArgumentList.Add($arg)}
  $info.Environment.Clear()
  $environment=@{SystemRoot=$env:SystemRoot;WINDIR=$env:WINDIR;PATH=(Split-Path $node -Parent);HOME=(Join-Path $root 'home');USERPROFILE=(Join-Path $root 'home');TEMP=(Join-Path $root 'temp');TMP=(Join-Path $root 'temp');APPDATA=(Join-Path $root 'appdata');LOCALAPPDATA=(Join-Path $root 'localappdata');PAL_APPROVED_P8_EXIT='JR_ONE_RUN'}
  foreach($k in $environment.Keys){$info.Environment[$k]=[string]$environment[$k]}
  if($clock.ElapsedMilliseconds -ge 7000){throw 'PRELAUNCH_BUDGET'}
  $process=[Diagnostics.Process]::new();$process.StartInfo=$info
  if(-not $process.Start()){throw 'HOST_START'}
  try{$job.Assign($process.Handle)}catch{if(-not $process.HasExited){$process.Kill();if(-not $process.WaitForExit(3000)){$code=97;throw 'UNASSIGNED_HOST_STOP_UNCERTAIN'}};throw}
  $stdout=[P8CappedStream]::new();$stderr=[P8CappedStream]::new()
  $outTask=$stdout.Copy($process.StandardOutput.BaseStream,(Join-Path $root 'host.stdout'));$errTask=$stderr.Copy($process.StandardError.BaseStream,(Join-Path $root 'host.stderr'))
  $admissionClock=[Diagnostics.Stopwatch]::StartNew()
  while(-not $process.HasExited){
    if($clock.ElapsedMilliseconds -ge 20000){throw 'SUPERVISOR_TIMEOUT'}
    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}
    $ids=@($job.Pids());if($ids.Count -gt 2){throw 'PROCESS_COUNT'}
    $ordered=@($ids|Where-Object{$_ -eq $process.Id})+@($ids|Where-Object{$_ -ne $process.Id})
    foreach($id in $ordered){if($seen.Add($id)){
      $identity=$job.Observe($id);$retainedIdentities.Add($identity)
      [IO.File]::AppendAllText((Join-Path $root 'process-identities.jsonl'),((@{pid=$id;image=$identity.Image;parent=$identity.ParentProcessId;created=$identity.CreationFileTimeUtc;inJob=$identity.InJob;error=$identity.Error}|ConvertTo-Json -Compress)+"`n"))
      if($identity.Error -or -not $identity.InJob -or $identity.CreationFileTimeUtc -le 0 -or -not $job.StillOwns($identity)){throw 'KERNEL_IDENTITY'}
      $image=$identity.Image;if($image.StartsWith('\\?\')){$image=$image.Substring(4)}
      if($id -eq $process.Id){
        if($null -ne $hostIdentity -or $image -ine $node){throw 'HOST_IDENTITY'};$hostIdentity=$identity
      }else{
        if($null -eq $hostIdentity -or $helperCount -ge 1 -or $image -ine $console -or -not $job.StillOwns($hostIdentity) -or $identity.ParentProcessId -ne $hostIdentity.ProcessId -or $identity.CreationFileTimeUtc -lt $hostIdentity.CreationFileTimeUtc -or ($identity.CreationFileTimeUtc-$hostIdentity.CreationFileTimeUtc) -gt 20000000){throw 'HELPER_IDENTITY'}
        Require-Pin $image 1003520 'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11';$helperCount++
      }
    }}
    # Wait the full helper birth window before GO, keeping retained kernel handles.
    if(-not $go -and $admissionClock.ElapsedMilliseconds -ge 2100){
      if($null -eq $hostIdentity -or -not $job.StillOwns($hostIdentity)){throw 'HOST_ADMISSION'}
      if($clock.ElapsedMilliseconds -ge 10000){throw 'INSUFFICIENT_WITNESS_BUDGET'}
      Write-NewText (Join-Path $root 'admitted.json') (@{hostPid=$process.Id;helpers=$helperCount;kernelBound=$true}|ConvertTo-Json)
      $process.StandardInput.Write("GO $PlanSha256`n");$process.StandardInput.Flush();$go=$true
    }
    Start-Sleep -Milliseconds 20
  }
  $naturalExit=$true
  if(-not $go -or $process.ExitCode -ne 0){throw 'HOST_EXIT'}
  if(-not $outTask.Wait(500) -or -not $errTask.Wait(500) -or $stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_INCOMPLETE'}
  $resultPath=Join-Path $root 'witness-evidence.json';$null=Require-PlainPath $resultPath
  if((Get-Item -LiteralPath $resultPath).Length -gt 65536){throw 'RESULT_CAP'}
  $result=[IO.File]::ReadAllText($resultPath)|ConvertFrom-Json
  if($result.planSha256 -cne $PlanSha256 -or $result.kind -cne 'EXIT_HELPER_ONLY_NOT_R03_NATIVE_HOST' -or $result.referencedInterval -ne $true -or $result.helperSha256 -cne $plan.helperSha256 -or $result.hostCandidateSha256 -cne $plan.hostCandidateSha256){throw 'RESULT_BINDING'}
  if([IO.File]::ReadAllText((Join-Path $root 'host.stdout')) -cne "P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP`n"){throw 'PASS_MARKER'}
  $code=0
}catch{Write-Output ('P8_EXIT_FAIL|'+$stage+'|'+$_.Exception.Message)}finally{
  if($null -ne $job){try{
    if($job.Active() -ne 0){$job.Stop()}
    while($job.Active() -ne 0 -and $clock.ElapsedMilliseconds -lt 29500){Start-Sleep -Milliseconds 20}
    $jobEmpty=$job.Active() -eq 0;if(-not $jobEmpty){throw 'JOB_REMAINS'}
  }catch{$code=97}finally{$job.Dispose()}}
  if($workspaceOwned){try{
    Write-NewText (Join-Path $root 'stopped-receipt.json') (@{qualification='EXIT_HELPER_ONLY';exitCode=$code;hostNaturalExit=$naturalExit;jobEmpty=$jobEmpty;stdoutBounded=($null -ne $stdout -and -not $stdout.Exceeded);stderrBounded=($null -ne $stderr -and -not $stderr.Exceeded);elapsedMs=$clock.ElapsedMilliseconds;cleanup='NONE_RETAIN_LOCAL_EVIDENCE'}|ConvertTo-Json)
  }catch{$code=97}}
  foreach($identity in $retainedIdentities){$identity.Dispose()};if($null -ne $process){$process.Dispose()}
}
if($code -eq 0){Write-Output 'P8_CURRENT_EXIT_SUPERVISOR_PASS|EXIT_HELPER_ONLY|NO_SDK_DATABASE_NETWORK|EVIDENCE_RETAINED'}
exit $code