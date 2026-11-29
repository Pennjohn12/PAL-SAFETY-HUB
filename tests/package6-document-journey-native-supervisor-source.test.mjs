import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildDocumentIntakeSupervisorSource} from '../tools/package6-document-intake-runtime-supervisor-source.mjs';
import {buildDocumentJourneyNativeSupervisorSource} from '../tools/package6-document-journey-native-supervisor-source.mjs';
const slice=(s,a,b)=>{const i=s.indexOf(a),j=s.indexOf(b,i);assert.ok(i>=0&&j>i);return s.slice(i,j);};
test('new native source retains actual kernel ownership, job stop and bounded output implementation',()=>{
 const old=buildDocumentIntakeSupervisorSource().source,{source,manifest}=buildDocumentJourneyNativeSupervisorSource();
 for(const [a,b]of [['public sealed class P6OwnedProcessIdentity',"\n'@"],['function Get-P6PathMetadata','function Assert-P6KernelImageIdentity']])assert.equal(slice(source,a,b),slice(old,a,b));
 assert.ok(source.includes("if($clock.ElapsedMilliseconds -ge 217000){throw 'SUPERVISOR_TIMEOUT'}"));
 assert.ok(source.includes("if($job.Active() -ne 0){$job.Stop();"));
 assert.ok(source.includes("if($job.Active() -ne 0){throw 'JOB_REMAINS'}"));
 assert.ok(source.includes('Assert-P6StoppedListenerSet $stoppedRows @($seen) $latchedInternalPort'));
 assert.ok(source.includes('$stopClock.ElapsedMilliseconds -lt 10000'));assert.ok(!source.includes('$until=[DateTime]::UtcNow.AddSeconds(10)'));
 assert.ok(manifest.activeWatchdogMs+manifest.successDrainMs+manifest.jobStopMs+manifest.postStopDrainMs+manifest.postDisposeDrainMs<manifest.supervisorMs);
 assert.equal(manifest.hardWallClockBound,false);
 assert.equal(manifest.sourceSha256,createHash('sha256').update(source).digest('hex'));
 assert.equal(manifest.executionReady,false);assert.equal(manifest.nativeQualified,false);
});
test('missing or wrong approval is guarded before actions and historical scope cannot launch successor',()=>{
 const {source}=buildDocumentJourneyNativeSupervisorSource();
 const gate=source.indexOf("if(-not $ApprovedSyntheticDocumentJourney -or $Executor -cne 'CONTROL_ROOM' -or");
 assert.ok(source.includes("Write-Output 'P6_LOCAL_STOP|EXACT_APPROVAL_REQUIRED';exit 1"));
 assert.ok(!source.includes('P6_JOURNEY_NATIVE_HOST_AND_PLAN_NOT_PREPARED'));
 assert.ok(gate>0&&gate<source.indexOf("$repo="));
 assert.ok(source.includes('ApprovedSyntheticDocumentJourney'));assert.ok(!source.includes('ApprovedSyntheticIntake'));
 assert.ok(source.includes('pal-p6-document-journey-runtime-r01'));assert.ok(!source.includes('pal-p6-document-intake-runtime'));
 assert.ok(source.includes('$plan.fixture.canonicalApplicationWrites -ne 31'));assert.ok(source.includes('$plan.fixture.actorProfileCreates -ne 3'));
 assert.ok(source.includes('$plan.fixture.nativeStorageOperations -ne 0'));assert.ok(source.includes('$plan.fixture.deletes -ne 0'));
 assert.ok(!source.includes('CLIENT_NODE'));assert.ok(!source.includes('client-main.mjs'));assert.ok(source.includes('$plan.ports.http -ne 0'));
 assert.ok(source.includes('$rechecked=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort $false'));
 const completion=source.slice(source.indexOf('    if($listenersApproved -and -not $listenersRechecked'));
 assert.ok(completion.indexOf("throw 'UNCLASSIFIED_COMPLETION_PROCESS'")>0);
 assert.ok(completion.indexOf("throw 'UNCLASSIFIED_COMPLETION_PROCESS'")<completion.indexOf('$process.StandardInput.Write("RECHECK'));
});
test('error path drains after stopping owned job and records uncertainty before final classification',()=>{
 const {source}=buildDocumentJourneyNativeSupervisorSource();
 const tail=source.slice(source.indexOf('}finally{',source.indexOf("throw 'MISSING_RESULT'")));
 assert.ok(tail.indexOf('$job.Stop()')<tail.indexOf('$drainVerified=$false'));
 const drain=tail.indexOf('WaitAll([Threading.Tasks.Task[]]$drains,5000)'),dispose=tail.indexOf('$process.StandardOutput.BaseStream.Dispose()'),second=tail.indexOf('WaitAll([Threading.Tasks.Task[]]$drains,1000)');
 assert.ok(drain>0&&dispose>drain&&second>dispose);
 assert.ok(tail.indexOf('P6_JOURNEY_DRAIN_UNCERTAIN')<tail.indexOf("'supervisor-result.json'"));
 assert.ok(tail.includes('streamDrainVerified=$drainVerified'));assert.ok(tail.includes("$code=97;Write-Output 'P6_JOURNEY_DRAIN_UNCERTAIN"));
});
test('changed native predecessor is rejected before adaptation',()=>{
 const original=buildDocumentIntakeSupervisorSource();assert.throws(()=>buildDocumentJourneyNativeSupervisorSource(()=>({...original,source:original.source+'\n'})));
});
test('seen process identifiers must retain exact live kernel identity at every admission snapshot',()=>{
 const {source}=buildDocumentJourneyNativeSupervisorSource();
 const helper=slice(source,'function Assert-P6RetainedLiveSet','function Assert-P6OwnedListenerSet');
 assert.ok(helper.includes('$captured.Count -ne 1 -or -not $Job.StillOwns($captured[0])'));
 assert.equal(source.split('Assert-P6RetainedLiveSet $jobIds $seen $retainedIdentities $job').length,2);
 assert.equal(source.split('Assert-P6RetainedLiveSet $ownedIds $seen $retainedIdentities $job').length,3);
 const complete=source.slice(source.indexOf('    if($listenersApproved -and -not $listenersRechecked'));
 assert.ok(complete.indexOf('Assert-P6RetainedLiveSet')<complete.indexOf('$process.StandardInput.Write("RECHECK'));
});
test('success after configured deadline is rejected even after host exit or delayed stream drain',()=>{
 const {source}=buildDocumentJourneyNativeSupervisorSource();
 const check="if($clock.ElapsedMilliseconds -ge 240000){$code=97;Write-Output 'P6_JOURNEY_DEADLINE_EXCEEDED|PRESERVE_EVERYTHING'}";
 assert.equal(source.split(check).length,3);
 assert.ok(source.indexOf(check)<source.indexOf("'supervisor-result.json'"));
 assert.ok(source.lastIndexOf(check)>source.indexOf('foreach($retained in $retainedIdentities){$retained.Dispose()}'));
 assert.ok(source.lastIndexOf(check)<source.indexOf("if($code -eq 0){Write-Output 'P6_LOCAL_SUPERVISOR_PASS"));
});

test('materialized own script must match plan path bytes and hash before workspace actions',()=>{
 const {source,manifest}=buildDocumentJourneyNativeSupervisorSource();
 const guard=source.indexOf("throw 'SUPERVISOR_PLAN_PIN'");
 const pin=source.indexOf('Require-Pin $PSCommandPath $plan.supervisorGenerated.bytes $plan.supervisorGenerated.sha256');
 assert.ok(guard>0&&pin>guard&&pin<source.indexOf("$stage='FRESH_WORKSPACE'"));
 assert.ok(source.includes("$plan.supervisorGenerated.path -cne $PSCommandPath.Replace('\\','/')"));
 assert.ok(source.includes('$plan.supervisorGenerated.sha256 -cne $ExpectedSourceHash'));
 assert.ok(source.includes('$plan.supervisorGenerated.materialized -ne $false'));
 assert.ok(source.includes('$plan.supervisorGenerated.materializationRequiredBeforeLaunch -ne $true'));
 assert.ok(source.includes('$plan.supervisorGenerated.verifyOwnPathAndHashBeforeRelease -ne $true'));
 assert.equal(manifest.sourcePreparationComplete,true);assert.equal(manifest.executionReady,false);
});
