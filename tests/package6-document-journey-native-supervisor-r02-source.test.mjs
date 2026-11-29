import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeSupervisorR02Source as build,JOURNEY_R02_SUPERVISOR_INPUT as pin} from '../tools/package6-document-journey-native-supervisor-r02-source.mjs';
import {LOCK_RUNTIME_BUNDLE} from '../tools/package6-document-lock-runtime-source.mjs';
const original=()=>readFileSync(new URL('../tools/package6-document-journey-runtime-local-run-r01.ps1',import.meta.url));
test('R02 changes only exact attempt identities in hash pinned consumed R01 script',()=>{
 const raw=original(),{source,manifest}=build();assert.equal(raw.length,pin.bytes);
 const restored=source.replaceAll('pal-p6-document-journey-runtime-r02','pal-p6-document-journey-runtime-r01')
 .replaceAll('package6-document-journey-runtime-local-host-r02.mjs','package6-document-journey-runtime-local-host.mjs')
 .replaceAll('package6-document-journey-runtime-local-scope-r02.mjs','package6-document-journey-runtime-local-scope.mjs')
 .replaceAll('package6-document-journey-runtime-local-run-r02.ps1','package6-document-journey-runtime-local-run-r01.ps1')
 .replaceAll('document-journey-r02','document-journey-r01')
 .replaceAll('package6-document-journey-native-supervisor-r02-source.mjs','package6-document-journey-native-supervisor-source.mjs');
 assert.equal(restored,raw.toString('utf8'));assert.equal(manifest.sourceSha256,createHash('sha256').update(source).digest('hex'));
 assert.equal(manifest.bundleSha256,LOCK_RUNTIME_BUNDLE);
 assert.ok(source.includes("$plan.version -cne '"+manifest.bundleSha256+"'"));
 assert.equal(manifest.sourceBytes,Buffer.byteLength(source));assert.equal(manifest.executionReady,false);
});
test('changed predecessor content size or representation fails before adaptation',()=>{
 const raw=original(),changed=Buffer.from(raw);changed[100]^=1;
 for(const input of [changed,Buffer.concat([raw,Buffer.from('\n')]),raw.toString('utf8'),null])assert.throws(()=>build(()=>input),/INPUT_PIN/);
});
test('R02 retains exact approval, plan selfpin, Job, listener and shutdown guards and fixed budgets',()=>{
 const {source,manifest}=build();
 for(const text of ["if(-not $ApprovedSyntheticDocumentJourney -or $Executor -cne 'CONTROL_ROOM'",'SUPERVISOR_PLAN_PIN',
 'Require-Pin $PSCommandPath $plan.supervisorGenerated.bytes $plan.supervisorGenerated.sha256',
 'Assert-P6RetainedLiveSet $jobIds $seen $retainedIdentities $job','Assert-P6StoppedListenerSet',
 "if($clock.ElapsedMilliseconds -ge 217000){throw 'SUPERVISOR_TIMEOUT'}",'P6_JOURNEY_DEADLINE_EXCEEDED',
 'P6_JOURNEY_DRAIN_UNCERTAIN','PAL_APPROVED_P6_DOCUMENT_JOURNEY'])assert.ok(source.includes(text),text);
 assert.equal(manifest.hostMs,210000);assert.equal(manifest.supervisorMs,240000);assert.equal(manifest.activeWatchdogMs,217000);
 assert.ok(!source.includes('document-journey-runtime-r01'));assert.ok(!source.includes('CLIENT_NODE'));
});
