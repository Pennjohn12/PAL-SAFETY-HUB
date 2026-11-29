// Source-only successor of the reviewed intake Windows Job supervisor. Native
// process ownership code is retained, not replaced by caller boolean attestations.
// No write, compile, launch, SDK import or permission change occurs here.
import {createHash} from 'node:crypto';
import {buildDocumentIntakeSupervisorSource} from './package6-document-intake-runtime-supervisor-source.mjs';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
const PIN='cdde319d96e984c3ed7bb55313bfbe041b7efb513d62878dda5787022d56970e';
const hash=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_JOURNEY_NATIVE_SUPERVISOR_SOURCE_DENIED');};
function once(s,a,b){if(s.split(a).length!==2)deny();return s.replace(a,()=>b);}
export function buildDocumentJourneyNativeSupervisorSource(build=buildDocumentIntakeSupervisorSource){
 const prior=build();if(typeof prior?.source!=='string'||hash(prior.source)!==PIN||Buffer.byteLength(prior.source)!==40653)deny();
 let source=prior.source;
 source=source.replaceAll('document-intake-runtime','document-journey-runtime').replaceAll('document-intake-r01','document-journey-r01')
  .replaceAll('ApprovedSyntheticIntake','ApprovedSyntheticDocumentJourney').replaceAll('PAL_APPROVED_P6_DOCUMENT_INTAKE','PAL_APPROVED_P6_DOCUMENT_JOURNEY')
  .replaceAll('intake-complete.json','journey-complete.json').replaceAll('INTAKE_COMPLETE_BEFORE_CLASSIFICATION','JOURNEY_COMPLETE_BEFORE_CLASSIFICATION')
  .replaceAll('P6_INTAKE_HOST_PASS','P6_JOURNEY_HOST_PASS');
 // First native target is the full handler/Firestore graph in the owned host,
 // not the old eight-case HTTP client. No second Node or HTTP listener allowed.
 const clientStart=source.indexOf('    if($listenersApproved -and -not $clientApproved');
 const clientEnd=source.indexOf('    if($clientApproved -and -not $listenersRechecked',clientStart);
 if(clientStart<0||clientEnd<=clientStart)deny();source=source.slice(0,clientStart)+source.slice(clientEnd);
 source=source.replaceAll("'HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE'","'HOST_NODE','FIRESTORE_JAVA'")
  .replaceAll('HOST_NODE,FIRESTORE_JAVA,CLIENT_NODE','HOST_NODE,FIRESTORE_JAVA');
 source=once(source,"    elseif($image -ieq $Node -and $LaunchLabel -ceq 'client'){$role='CLIENT_NODE'}\n",'');
 source=once(source,"          'client' {$binary=$Plan.node;$argsExpected=@($binary,($Plan.root+'/candidate/client-main.mjs'))}\n",'');
 source=once(source,'$ConsoleParents.Count -ge 3','$ConsoleParents.Count -ge 2');
 source=once(source,'$plan.consoleHelper.maxProcesses -ne 3','$plan.consoleHelper.maxProcesses -ne 2');
 source=once(source,'$clientApproved=$false;','');
 source=once(source,'if($clientApproved -and -not $listenersRechecked','if($listenersApproved -and -not $listenersRechecked');
 source=once(source,'$plan.ports.http -ne 8099','$plan.ports.http -ne 0');
 source=once(source,'[bool]$ExpectHttp=$true','[bool]$ExpectHttp=$false');
 source=once(source,'$rechecked=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort',
  '$rechecked=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort $false');
 source=once(source,'      $ownedIds=@($job.Pids());$listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)',
  "      $ownedIds=@($job.Pids())\n      if(@($ownedIds|Where-Object{-not $seen.Contains([int]$_)}).Count){throw 'UNCLASSIFIED_COMPLETION_PROCESS'}\n      $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)");
 source=once(source,'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7',LOCK_RUNTIME_BUNDLE);
 // Account for the original success drain too: 5s + Job stop10s + final5s/1s.
 // These are configured wait budgets, not a hard bound on synchronous OS IO.
 source=once(source,"if($clock.ElapsedMilliseconds -ge 225000){throw 'SUPERVISOR_TIMEOUT'}","if($clock.ElapsedMilliseconds -ge 217000){throw 'SUPERVISOR_TIMEOUT'}");
 source=once(source,"$until=[DateTime]::UtcNow.AddSeconds(10);while($job.Active() -ne 0 -and [DateTime]::UtcNow -lt $until)",
  "$stopClock=[Diagnostics.Stopwatch]::StartNew();while($job.Active() -ne 0 -and $stopClock.ElapsedMilliseconds -lt 10000)");
 source=once(source,"$until=[DateTime]::UtcNow.AddSeconds(2)","$launchClock=[Diagnostics.Stopwatch]::StartNew()");
 source=once(source,"}while([DateTime]::UtcNow -lt $until)","}while($launchClock.ElapsedMilliseconds -lt 2000)");
 const live=String.raw`function Assert-P6RetainedLiveSet([int[]]$OwnedIds,$Seen,$Retained,$Job){
  foreach($id in $OwnedIds){
    if($Seen.Contains([int]$id)){
      $captured=@($Retained|Where-Object{$_.ProcessId -eq $id})
      if($captured.Count -ne 1 -or -not $Job.StillOwns($captured[0])){throw 'RETAINED_PROCESS_IDENTITY_CHANGED'}
    }
  }
}
`;
 source=once(source,'function Assert-P6OwnedListenerSet(',live+'function Assert-P6OwnedListenerSet(');
 source=once(source,'    $jobIds=@($job.Pids())',
  '    $jobIds=@($job.Pids())\n    Assert-P6RetainedLiveSet $jobIds $seen $retainedIdentities $job');
 // Both pre-release and completion snapshots must retain exact kernel identity,
 // even if a process identifier is recycled after its original classification.
 if(source.split('      $ownedIds=@($job.Pids())').length!==3)deny();
 source=source.replaceAll('      $ownedIds=@($job.Pids())',
  '      $ownedIds=@($job.Pids())\n      Assert-P6RetainedLiveSet $ownedIds $seen $retainedIdentities $job');
 source=once(source,"    $plan.fixture.records -ne 3 -or $plan.fixture.creates -ne 3 -or $plan.fixture.updates -ne 1 -or\n    $plan.fixture.commits -ne 2 -or $plan.fixture.cases -ne 8 -or $plan.fixture.journalLines -ne 5 -or\n    $plan.fixture.objects -ne 0 -or $plan.fixture.deletes -ne 0 -or",
  "    $plan.fixture.canonicalApplicationWrites -ne 31 -or $plan.fixture.intakeSeedWrites -ne 1 -or\n    $plan.fixture.actorProfileCreates -ne 3 -or $plan.fixture.modeledAuthCreates -ne 3 -or\n    $plan.fixture.canonicalPaths -ne 13 -or $plan.fixture.auditPaths -ne 8 -or\n    $plan.fixture.canonicalStages -ne 13 -or $plan.fixture.preAuthorityDenials -ne 3 -or\n    $plan.fixture.denialWrites -ne 0 -or $plan.fixture.modeledObjects -ne 2 -or\n    $plan.fixture.nativeStorageOperations -ne 0 -or $plan.fixture.deletes -ne 0 -or");
 // Assembled source stays fail-closed without exact approval and independent hashes.
 const selfPin=String.raw`  if($plan.supervisorGenerated.path -cne $PSCommandPath.Replace('\','/') -or
    $plan.supervisorGenerated.sourceBuilder -cne 'tools/package6-document-journey-native-supervisor-source.mjs' -or
    $plan.supervisorGenerated.materialized -ne $false -or
    $plan.supervisorGenerated.materializationRequiredBeforeLaunch -ne $true -or
    $plan.supervisorGenerated.verifyOwnPathAndHashBeforeRelease -ne $true -or
    $plan.supervisorGenerated.sha256 -cne $ExpectedSourceHash -or
    $plan.supervisorGenerated.bytes -le 0){throw 'SUPERVISOR_PLAN_PIN'}
  Require-Pin $PSCommandPath $plan.supervisorGenerated.bytes $plan.supervisorGenerated.sha256
`;
 source=once(source,'  foreach($pin in $plan.files){',selfPin+'  foreach($pin in $plan.files){');
 // The original success path drains streams, but timeout/error paths skip it.
 // Reuse the same retained Job shutdown first, then independently bound drain
 // and pipe disposal before writing any final classification.
 const drain=String.raw`  $drainVerified=$false
  try{
    $drains=@(@($outTask,$errTask)|Where-Object{$null -ne $_})
    if($drains.Count -gt 0){
      if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$drains,5000)){
        if($null -ne $process){$process.StandardOutput.BaseStream.Dispose();$process.StandardError.BaseStream.Dispose()}
        if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$drains,1000)){throw 'FINAL_STREAM_DRAIN_UNVERIFIED'}
      }
      foreach($drain in $drains){if($drain.IsFaulted -or $drain.IsCanceled){throw 'FINAL_STREAM_DRAIN_FAILED'}}
    }
    $drainVerified=$true
  }catch{$code=97;Write-Output 'P6_JOURNEY_DRAIN_UNCERTAIN|PRESERVE_EVERYTHING'}
`;
 source=once(source,"  if($workspaceOwned -and (Test-Path -LiteralPath (Join-Path $root 'RUN_STARTED'))){",drain+"  if($workspaceOwned -and (Test-Path -LiteralPath (Join-Path $root 'RUN_STARTED'))){");
 source=once(source,"@{exitCode=$code;elapsedMs=$clock.ElapsedMilliseconds;stage=$stage;cleanup='NONE_RETAIN_ALL_EVIDENCE'}",
  "@{exitCode=$code;elapsedMs=$clock.ElapsedMilliseconds;stage=$stage;streamDrainVerified=$drainVerified;cleanup='NONE_RETAIN_ALL_EVIDENCE'}");
 const elapsed="if($clock.ElapsedMilliseconds -ge 240000){$code=97;Write-Output 'P6_JOURNEY_DEADLINE_EXCEEDED|PRESERVE_EVERYTHING'}";
 source=once(source,"  if($workspaceOwned -and (Test-Path -LiteralPath (Join-Path $root 'RUN_STARTED'))){",
  '  '+elapsed+"\n  if($workspaceOwned -and (Test-Path -LiteralPath (Join-Path $root 'RUN_STARTED'))){");
 source=once(source,"if($code -eq 0){Write-Output 'P6_LOCAL_SUPERVISOR_PASS|SYNTHETIC_ONLY|NO_DEPLOYMENT|EVIDENCE_RETAINED'}",
  elapsed+"\nif($code -eq 0){Write-Output 'P6_LOCAL_SUPERVISOR_PASS|SYNTHETIC_ONLY|NO_DEPLOYMENT|EVIDENCE_RETAINED'}");
 if(source.includes('document-intake')||source.includes('PAL_APPROVED_P6_DOCUMENT_INTAKE')||/CLIENT_NODE|clientApproved|client-main\.mjs/.test(source))deny();
 return Object.freeze({source,manifest:Object.freeze({scope:'NATIVE_WINDOWS_JOB_SOURCE_ONLY_FIRESTORE_LOCAL_AUTH_STORAGE_MODELED',
  sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),inputSha256:PIN,bundleSha256:LOCK_RUNTIME_BUNDLE,
  hostMs:210000,supervisorMs:240000,activeWatchdogMs:217000,successDrainMs:5000,jobStopMs:10000,postStopDrainMs:5000,postDisposeDrainMs:1000,
  hardWallClockBound:false,deadlineScope:'CONFIGURED_WAITS_AND_FINAL_ELAPSED_REJECTION_NOT_CANCELLATION_OF_BLOCKING_OS_CALLS',
  roles:Object.freeze(['HOST_NODE','FIRESTORE_JAVA']),workflowTransport:'DIRECT_HANDLER_CALLS_NO_HTTP_CLIENT',
  fixedPorts:Object.freeze([8095,8096,9152]),reservedAbsentPort:8099,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
  sourcePreparationComplete:true,
  missing:Object.freeze(['EXACT_NEW_ONE_RUN_APPROVAL','NATIVE_QUALIFICATION_NOT_RUN','ACTUAL_AUTH_STORAGE_SCANNER_ACCEPTANCE'])})});
}
