// SOURCE ONLY. Emits data/text, never creates a workspace, imports generated
// code, installs hooks, compiles C#, starts a child, or modifies an ACL.
import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentSessionCollectionRunnerSource} from './package6-document-session-collection-runner-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-session-collection-host-r01';
const node='C:/Users/JVPAN/AppData/Local/Packages/OpenAI.Codex_2p2nqsd0c76g0/LocalCache/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
export function buildDocumentSessionCollectionSupervisorSource(){
 const old=fs.readFileSync(new URL('./package6-document-journey-runtime-local-run-r09.ps1',import.meta.url));
 if(hash(old)!=='74898f81c8a8617f8c1ef7bfe8a6117d490e743b9fed580fa0475ef8eee70813')throw Error('P6_COLLECTION_SUPERVISOR_PIN');
 const prior=old.toString('utf8'),take=(start,end)=>{const a=prior.indexOf(start),b=prior.indexOf(end,a);if(a<0||b<a)throw Error('P6_COLLECTION_SUPERVISOR_SHAPE');return prior.slice(a,b);};
 const helpers=take('function Get-P6PathMetadata(', 'function Assert-P6KernelImageIdentity(').replace('2160000','150000');
 let native=take("  Add-Type -TypeDefinition @'\nusing System;\nusing System.IO;",'  $job=[P6RulesJob]::new()');
 const active=native.split('\n').find(line=>line.includes('public uint Active()'));
 if(!active)throw Error('P6_COLLECTION_ACCOUNTING_SHAPE');
 native=native.replace(active,active+'\n'+active.replace('Active()','TotalStarted()').replace('.Active;','.Total;'));
 const acl=take('  $acl=[Security.AccessControl.DirectorySecurity]::new();','  Write-NewText (Join-Path $root \'RUN_STARTED\')');
 const built=buildDocumentSessionCollectionRunnerSource(),files={...built.files};
 const exitBytes=fs.readFileSync(new URL('./package6-document-journey-exit-r09-helper.mjs',import.meta.url));
 if(hash(exitBytes)!=='ff26ec6f9574736fd95fc3af03e50103088d499410edebf18b2779804b827943')throw Error('P6_COLLECTION_EXIT_PIN');
 files['package6-document-session-collection-exit.generated.mjs']=exitBytes.toString().replaceAll('P6_JOURNEY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP','P6_COLLECTION_PASS|COLLECTION_ONLY|NO_DATA').replaceAll('P6_JOURNEY_EXIT_ARGUMENTS','P6_COLLECTION_EXIT_ARGUMENTS');
 files[built.manifest.entry]+=String.raw`
// Future child bootstrap: private GO pipe; no execution during source build.
import fsBootstrap from 'node:fs';import processBootstrap from 'node:process';
import {setTimeout as scheduleExit,clearTimeout as cancelExit} from 'node:timers';
import {flushSuccessfulCompletion} from './package6-document-session-collection-exit.generated.mjs';
try{
 const gate=await new Promise((resolve,reject)=>{let value='';const input=processBootstrap.stdin;
  input.setEncoding('ascii');input.on('data',chunk=>{value+=chunk;if(value.length>140){reject(Error('GO'));input.pause();}else if(value.endsWith('\n')){input.pause();resolve(value);}});input.once('error',reject);input.once('end',()=>reject(Error('GO')));
 });
 const match=/^GO ([a-f0-9]{64}) ([a-f0-9]{64})\n$/.exec(gate);if(!match)throw Error('GO');
 const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-session-collection-host-r01';
 const planPath=root+'/approved-plan.json',stat=fsBootstrap.lstatSync(planPath);if(!stat.isFile()||stat.isSymbolicLink()||stat.size<1||stat.size>4194304||fsBootstrap.realpathSync(planPath).replaceAll('\\','/').toLowerCase()!==planPath.toLowerCase())throw Error('PLAN_PATH');
 const bytes=fsBootstrap.readFileSync(planPath);if(bytes.length!==stat.size||createHash('sha256').update(bytes).digest('hex')!==match[1])throw Error('PLAN');
 const plan=JSON.parse(bytes);if(plan.attempt!=='session-collection-r01'||plan.root!==root||plan.dataOperations!==0||plan.network!=='DENY_ALL'||Date.now()>=Date.parse(plan.stopUtc))throw Error('SCOPE');
 const receipt=Buffer.from(JSON.stringify({version:1,pid:processBootstrap.pid,parentPid:processBootstrap.ppid,nonce:match[2],planSha256:match[1],executable:processBootstrap.execPath}));
 if(receipt.length>1024)throw Error('RECEIPT');const fd=fsBootstrap.openSync(root+'/child.pid.json','wx',0o600);try{fsBootstrap.writeFileSync(fd,receipt);fsBootstrap.fsyncSync(fd);}finally{fsBootstrap.closeSync(fd);}
 const entry=plan.files.find(f=>f.path==='package6-document-session-collection-runner.generated.mjs');const admission=plan.files.find(f=>f.path==='package6-document-session-collection-admission.generated.mjs');
 const result=await collectDocumentSessionClasses({runnerSha256:entry.sha256,admissionSha256:admission.sha256,environment:plan.environment});
 const resultFd=fsBootstrap.openSync(root+'/collection-result.json','wx',0o600);try{fsBootstrap.writeFileSync(resultFd,JSON.stringify(result));fsBootstrap.fsyncSync(resultFd);}finally{fsBootstrap.closeSync(resultFd);}
 flushSuccessfulCompletion({write:(text,done)=>processBootstrap.stdout.write(text,done),exit:code=>processBootstrap.exit(code),schedule:scheduleExit,cancel:cancelExit});
}catch{processBootstrap.stderr.write('P6_COLLECTION_FAILED|EVIDENCE_RETAINED\n');processBootstrap.exitCode=1;}
`;
 const plan={schemaVersion:1,attempt:'session-collection-r01',root,node,childMs:120000,supervisorMs:180000,shutdownReserveMs:30000,stopUtc:'2026-11-17T15:00:00.000Z',outputBytesPerStream:2097152,network:'DENY_ALL',dataOperations:0,retries:0,cleanup:'NONE_RETAIN_ALL_EVIDENCE',environment:{SystemRoot:'C:\\Windows',WINDIR:'C:\\Windows',TEMP:root+'/temp',TMP:root+'/temp',PATH:node.slice(0,node.lastIndexOf('/')),COMSPEC:'C:\\Windows\\System32\\cmd.exe'},files:Object.entries(files).map(([path,text])=>({path,bytes:Buffer.byteLength(text),sha256:hash(text),base64:Buffer.from(text).toString('base64')})),currentWholePageSha256:hash(fs.readFileSync(new URL('../projects.html',import.meta.url))),sameVersionUiAcceptance:false,executionReady:false,nativeQualified:false};
 const supervisor=`# SOURCE CANDIDATE ONLY. Separate exact approval required; no preparation mode.
param([switch]$ApprovedCollectionOnly,[string]$Executor='', [string]$ExpectedSourceHash='', [string]$PlanFile='', [string]$PlanSha256='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not $ApprovedCollectionOnly -or $Executor -cne 'CONTROL_ROOM' -or $ExpectedSourceHash -cnotmatch '\\A[a-f0-9]{64}\\z' -or $PlanSha256 -cnotmatch '\\A[a-f0-9]{64}\\z'){throw 'EXACT_APPROVAL_REQUIRED'}
$root='${root.replaceAll('/','\\')}';$node='${node.replaceAll('/','\\')}'
$pwsh='C:\\Users\\JVPAN\\.cache\\codex-runtimes\\codex-primary-runtime\\dependencies\\native\\powershell\\pwsh.exe'
$clock=[Diagnostics.Stopwatch]::StartNew();$job=$null;$process=$null;$identity=$null;$outTask=$null;$errTask=$null;$workspaceOwned=$false;$code=1;$stage='PREFLIGHT';$shutdownVerified=$false;$drainVerified=$false
${helpers}
try{
 if([Environment]::ProcessPath -cne $pwsh){throw 'HOST_IDENTITY'}
 Require-Pin $pwsh 301360 '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
 Require-Pin $node 86997320 '0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'
 $null=Require-PlainPath $PSCommandPath;if((Get-FileHash -LiteralPath $PSCommandPath).Hash.ToLowerInvariant() -cne $ExpectedSourceHash){throw 'SUPERVISOR_PIN'}
 $null=Require-PlainPath $PlanFile;$planStream=[IO.File]::Open($PlanFile,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{if($planStream.Length -lt 1 -or $planStream.Length -gt 4194304){throw 'PLAN_SIZE'};$planBytes=[byte[]]::new([int]$planStream.Length);$planStream.ReadExactly($planBytes)}finally{$planStream.Dispose()}
 if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($planBytes)).ToLowerInvariant() -cne $PlanSha256){throw 'PLAN_PIN'}
 $planText=[Text.UTF8Encoding]::new($false,$true).GetString($planBytes);$plan=$planText|ConvertFrom-Json
 if($plan.attempt -cne 'session-collection-r01' -or $plan.root -cne $root.Replace('\\','/') -or $plan.node -cne $node.Replace('\\','/') -or $plan.childMs -ne 120000 -or $plan.supervisorMs -ne 180000 -or $plan.shutdownReserveMs -ne 30000 -or $plan.dataOperations -ne 0 -or $plan.retries -ne 0 -or $plan.network -cne 'DENY_ALL' -or $plan.files.Count -ne ${plan.files.length} -or $plan.outputBytesPerStream -ne 2097152 -or $plan.stopUtc -cne '2026-11-17T15:00:00.000Z'){throw 'PLAN_SCOPE'}
 if([DateTime]::UtcNow.AddMilliseconds(180000) -ge [DateTime]::Parse($plan.stopUtc).ToUniversalTime()){throw 'CUTOFF'}
 if(Test-Path -LiteralPath $root){throw 'ATTEMPT_CONSUMED_OR_ROOT_EXISTS'}
 $null=Require-PlainPath (Split-Path $root -Parent)
 $names=@{};foreach($row in $plan.files){if($row.path -cnotmatch '\\A[a-z0-9-]+\\.(mjs|json)\\z' -or $names.ContainsKey($row.path) -or $row.bytes -lt 1 -or $row.bytes -gt 2097152 -or $row.sha256 -cnotmatch '\\A[a-f0-9]{64}\\z'){throw 'CANDIDATE_SCOPE'};$names[$row.path]=$true;$bytes=[Convert]::FromBase64String($row.base64);if($bytes.Length -ne $row.bytes -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $row.sha256){throw 'CANDIDATE_PIN'}}
 $null=New-Item -ItemType Directory -Path $root -ErrorAction Stop;$workspaceOwned=$true
${acl}
 Write-NewText (Join-Path $root 'RUN_STARTED') ('ONE_ATTEMPT '+[DateTime]::UtcNow.ToString('o'))
 foreach($name in @('candidate','temp')){$null=[IO.Directory]::CreateDirectory((Join-Path $root $name))}
 Write-NewText (Join-Path $root 'approved-plan.json') $planText
 Require-Pin (Join-Path $root 'approved-plan.json') $planBytes.Length $PlanSha256
 foreach($row in $plan.files){$name=Join-Path (Join-Path $root 'candidate') $row.path;$stream=[IO.File]::Open($name,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$bytes=[Convert]::FromBase64String($row.base64);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()};Require-Pin $name $row.bytes $row.sha256}
${native}
 $job=[P6RulesJob]::new();$info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$node;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.WorkingDirectory=$root;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 $info.ArgumentList.Add((Join-Path $root 'candidate\\package6-document-session-collection-runner.generated.mjs'));$info.Environment.Clear()
 $keys=@($plan.environment.PSObject.Properties.Name|Sort-Object);if(($keys -join '|') -cne 'COMSPEC|PATH|SystemRoot|TEMP|TMP|WINDIR'){throw 'ENVIRONMENT_SCOPE'}
 foreach($key in $keys){$info.Environment[$key]=[string]$plan.environment.$key}
 if($clock.ElapsedMilliseconds -ge 150000 -or [DateTime]::UtcNow.AddMilliseconds(30000) -ge [DateTime]::Parse($plan.stopUtc).ToUniversalTime()){throw 'PREFLIGHT_DEADLINE'}
 $stage='CHILD';$process=[Diagnostics.Process]::new();$process.StartInfo=$info;if(-not $process.Start()){throw 'START'}
 try{$job.Assign($process.Handle)}catch{if(-not $process.HasExited){$process.Kill();if(-not $process.WaitForExit(5000)){$code=97;throw 'UNASSIGNED_CHILD_UNCERTAIN'}};throw}
 $identity=$job.Observe($process.Id)
 if($null -ne $identity.Error -or -not $identity.InJob -or $identity.Image -ine $node -or $identity.ParentProcessId -ne $PID -or -not $job.StillOwns($identity)){throw 'KERNEL_IDENTITY'}
 Write-NewText (Join-Path $root 'kernel-identity.json') (@{pid=$identity.ProcessId;parentPid=$identity.ParentProcessId;image=$identity.Image;creation=$identity.CreationFileTimeUtc;inJob=$identity.InJob}|ConvertTo-Json)
 $stdout=[P6CappedStream]::new();$stderr=[P6CappedStream]::new();$outTask=$stdout.Copy($process.StandardOutput.BaseStream,(Join-Path $root 'child.stdout'));$errTask=$stderr.Copy($process.StandardError.BaseStream,(Join-Path $root 'child.stderr'))
 $nonceBytes=[byte[]]::new(32);[Security.Cryptography.RandomNumberGenerator]::Fill($nonceBytes);$nonce=[Convert]::ToHexString($nonceBytes).ToLowerInvariant()
 foreach($row in $plan.files){Require-Pin (Join-Path (Join-Path $root 'candidate') $row.path) $row.bytes $row.sha256}
 if($clock.ElapsedMilliseconds -ge 150000 -or [DateTime]::UtcNow.AddMilliseconds(30000) -ge [DateTime]::Parse($plan.stopUtc).ToUniversalTime() -or $job.TotalStarted() -ne 1){throw 'GO_DEADLINE_OR_DESCENDANT'}
 $childClock=[Diagnostics.Stopwatch]::StartNew();$process.StandardInput.Write("GO $PlanSha256 $nonce\x60n");$process.StandardInput.Flush();$process.StandardInput.Close()
 while(-not $process.HasExited){if($childClock.ElapsedMilliseconds -ge 120000 -or $clock.ElapsedMilliseconds -ge 150000){throw 'DEADLINE'};if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'};if($job.TotalStarted() -ne 1){throw 'UNEXPECTED_DESCENDANT'};foreach($id in @($job.Pids())){if($id -ne $process.Id){throw 'UNEXPECTED_DESCENDANT'}};if(-not $job.StillOwns($identity) -and -not $process.HasExited){throw 'IDENTITY_DRIFT'};Start-Sleep -Milliseconds 100}
 if($childClock.ElapsedMilliseconds -ge 120000 -or $clock.ElapsedMilliseconds -ge 150000){throw 'LATE_EXIT'}
 if($job.Active() -ne 0 -or $job.TotalStarted() -ne 1){throw 'DESCENDANT_REMAINS_OR_EXISTED'}
 if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask),5000)){throw 'STREAM_DRAIN'}
 if($process.ExitCode -ne 0 -or $stdout.Exceeded -or $stderr.Exceeded -or $stderr.Bytes -ne 0){throw 'CHILD_FAILED'}
 $receiptPath=Join-Path $root 'child.pid.json';$null=Require-PlainPath $receiptPath;if((Get-Item $receiptPath).Length -gt 1024){throw 'RECEIPT_SIZE'};$receipt=[IO.File]::ReadAllText($receiptPath)|ConvertFrom-Json
 if($receipt.version -ne 1 -or $receipt.pid -ne $process.Id -or $receipt.parentPid -ne $PID -or $receipt.nonce -cne $nonce -or $receipt.planSha256 -cne $PlanSha256 -or $receipt.executable -ine $node){throw 'RECEIPT_IDENTITY'}
 $text=[IO.File]::ReadAllText((Join-Path $root 'child.stdout'));if($text -cne "P6_COLLECTION_PASS|COLLECTION_ONLY|NO_DATA\x60n"){throw 'RESULT_MARKER'}
 $resultPath=Join-Path $root 'collection-result.json';$null=Require-PlainPath $resultPath;if((Get-Item -LiteralPath $resultPath).Length -gt 2048){throw 'RESULT_SIZE'};$result=[IO.File]::ReadAllText($resultPath)|ConvertFrom-Json
 if($result.scope -cne 'COLLECTION_ONLY' -or $result.requiredExports -ne 15 -or $result.sessionClasses -ne 6 -or $result.esmCollected -ne $true -or $result.restoredHooks -ne 4 -or $result.blocked -ne 0 -or $result.closureFailures -ne 0 -or $result.authConstructed -ne $false -or $result.transportAttached -ne $false -or $result.dataOperations -ne 0){throw 'RESULT_SCOPE'}
 $code=0
}catch{Write-Output ('P6_COLLECTION_SUPERVISOR_FAIL|'+$stage+'|EVIDENCE_RETAINED')}
finally{
 if($null -ne $job){try{if($job.Active() -ne 0){$job.Stop();$stopClock=[Diagnostics.Stopwatch]::StartNew();while($job.Active() -ne 0 -and $stopClock.ElapsedMilliseconds -lt 10000){Start-Sleep -Milliseconds 100}};if($job.Active() -ne 0){throw 'JOB_REMAINS'};$shutdownVerified=$true}catch{$code=97}finally{$job.Dispose()}}
 try{$drains=@(@($outTask,$errTask)|Where-Object{$null -ne $_});if($drains.Count){if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$drains,5000)){if($null -ne $process){$process.StandardOutput.BaseStream.Dispose();$process.StandardError.BaseStream.Dispose()};if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$drains,1000)){throw 'DRAIN'}};foreach($drain in $drains){if($drain.IsFaulted -or $drain.IsCanceled){throw 'DRAIN_FAILED'}}};$drainVerified=$true}catch{$code=97}
 if($clock.ElapsedMilliseconds -ge 180000){$code=97}
 if($workspaceOwned){try{Write-NewText (Join-Path $root 'supervisor-result.json') (@{exitCode=$code;elapsedMs=$clock.ElapsedMilliseconds;stage=$stage;shutdownVerified=$shutdownVerified;streamDrainVerified=$drainVerified;cleanup='NONE_RETAIN_ALL_EVIDENCE'}|ConvertTo-Json)}catch{$code=97}}
 if($null -ne $identity){$identity.Dispose()};if($null -ne $process){$process.Dispose()}
}
if($code -eq 0 -and $shutdownVerified -and $drainVerified){Write-Output 'P6_COLLECTION_SUPERVISOR_PASS|NO_NETWORK|NO_DATA_OPERATIONS|EVIDENCE_RETAINED'}else{if($code -eq 0){$code=97}}
exit $code
`;
 return Object.freeze({supervisor,plan,manifest:Object.freeze({scope:'SOURCE_ONLY_SINGLE_COLLECTION_CHILD',supervisorSha256:hash(supervisor),supervisorBytes:Buffer.byteLength(supervisor),planSha256:hash(JSON.stringify(plan)),reusedSupervisorSha256:hash(old),nativeDefinitionsSha256:hash(native),childMs:120000,supervisorMs:180000,attempts:1,retries:0,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
