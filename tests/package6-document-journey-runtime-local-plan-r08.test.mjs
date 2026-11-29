// Source/model preparation only; no native graph, backend, root or process.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';
import {buildDocumentJourneyLocalPlanR08} from '../tools/package6-document-journey-runtime-local-plan-r08.mjs';
import {JOURNEY_LOCAL_R08 as C,digest,requireJourneyLocalPlanR08,prepareJourneyLocalGeneratedR08} from '../tools/package6-document-journey-runtime-local-scope-r08.mjs';
import {prepareJourneyLocalGeneratedR07} from '../tools/package6-document-journey-runtime-local-scope-r07.mjs';
import {buildDocumentJourneyNativeSupervisorR08Source,JOURNEY_R08_SUPERVISOR_EDITS} from '../tools/package6-document-journey-native-supervisor-r08-source.mjs';
import {measureDocumentJourneySourceBudget} from '../tools/package6-document-journey-source-budget-r08.mjs';
const plan=buildDocumentJourneyLocalPlanR08();
test('R08 pins exact inputs and measured partial-native timing without widening data or security scope',()=>{
 const prior=JSON.parse(fs.readFileSync(plan.predecessor.planPath));
 for(const key of ['project','backend','version','ports','fixture','limits','resources','rules','consoleHelper','internalFirestoreListener','diagnostics','syntheticSessions','modelCarrier','transportReadIdentity'])assert.deepEqual(JSON.parse(JSON.stringify(plan[key])),prior[key],key);
 assert.equal(plan.hostMs,2100000);assert.equal(plan.supervisorMs,2160000);assert.equal(plan.predecessor.deadlineIncreased,true);assert.equal(plan.predecessor.reuseExecutionApproval,false);assert.equal(plan.predecessor.preservedRoot,prior.root);
 assert.equal(plan.timingBasis.partialRun,true);assert.equal(plan.timingBasis.empiricalFloorMs,plan.timingBasis.elapsedToApprovedStatusCeilingMs+2*plan.timingBasis.largestCompletedStageCeilingMs);
 const paths=new Set(plan.files.map(r=>r.path));assert.equal(paths.size,plan.files.length);
 for(const row of plan.files){const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes,row.path);assert.equal(digest(bytes),row.sha256,row.path);}
 for(const p of [...plan.sourceEvidence.observedSourceReadPaths,...plan.sourceEvidence.generatedFiles.externalHelpers,...plan.timingBasis.receiptPins.map(r=>r.path)])assert.ok(paths.has(p),p);
 assert.equal(plan.sourceEvidence.retainedServerFiles,3112);assert.equal(fs.existsSync(C.root),false);assert.equal(fs.existsSync(prior.root),true);
 for(const flag of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven'])assert.equal(plan[flag],false);
 assert.equal(plan.executionStatus,'NOT_RUN');assert.equal(plan.approvalStatus,'REQUIRES_NEW_EXACT_USER_APPROVAL');
});
test('R08 generated inverse preserves every R07 byte except synthetic owner windows and fresh root',()=>{
 const current=prepareJourneyLocalGeneratedR08({startedAtMs:1900000000000}),prior=prepareJourneyLocalGeneratedR07({startedAtMs:1900000000000}),inverse={...current.files};
 for(const {name,before,after,count}of [...current.manifest.adaptation.edits].reverse()){assert.equal(inverse[name].split(after).length,count+1);inverse[name]=inverse[name].replaceAll(after,before);}assert.deepEqual(inverse,prior.files);
 for(const row of plan.sourceEvidence.generatedFiles.files){const source=current.files[row.name];assert.equal(Buffer.byteLength(source),row.bytes);assert.equal(digest(source),row.sha256);new vm.SourceTextModule(source);}
 for(const change of [{hostMs:1440000},{sourceBudgetGate:{...plan.sourceBudgetGate,empiricalFloorMs:0}},{transportReadIdentity:{...plan.transportReadIdentity,automaticRetryAllowed:true}},{syntheticSessions:{...plan.syntheticSessions,tokenLifetimeSeconds:2100}}])assert.throws(()=>requireJourneyLocalPlanR08({...plan,...change}));
 assert.equal(requireJourneyLocalPlanR08(plan),plan);
});
test('R08 host and supervisor inverse retains source verification, refusals and owned shutdown',()=>{
 const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8');
 const host=read('package6-document-journey-runtime-local-host-r08.mjs');assert.equal(host.replaceAll('R08','R07').replaceAll('r08','r07').replace('source-budget-r07.mjs','source-budget-r05.mjs'),read('package6-document-journey-runtime-local-host-r07.mjs'));new vm.SourceTextModule(host);
 const built=buildDocumentJourneyNativeSupervisorR08Source();let inverse=built.source;
 for(const [before,after,count]of [...JOURNEY_R08_SUPERVISOR_EDITS].reverse()){assert.equal(inverse.split(after).length,count+1);inverse=inverse.replaceAll(after,before);}
 assert.equal(inverse,read('package6-document-journey-runtime-local-run-r07.ps1'));assert.equal(digest(built.source),plan.supervisorGenerated.sha256);assert.equal(Buffer.byteLength(built.source),plan.supervisorGenerated.bytes);
 assert.equal(built.manifest.activeWatchdogMs,2137000);assert.equal(built.manifest.jobStopMs,10000);assert.equal(fs.existsSync(C.root),false);
});
test('R08 admission uses native partial-run floor even when three source-only samples look fast',()=>{
 const run=(remainingMs,cost=1000000n)=>{let t=0n;return measureDocumentJourneySourceBudget({remainingMs,nowNs:()=>t,assertCurrent:()=>{t+=cost;return true;}});};
 const small=run(1800000),fit=run(2050000),slow=run(2050000,1500000000n);
 assert.equal(small.canAttemptJourney,false);assert.equal(small.projectedVerificationMs,1418);assert.equal(small.projectedAdmissionMs,1761645);
 assert.equal(fit.canAttemptJourney,true);assert.equal(fit.nativeUpperBoundProven,false);assert.equal(slow.canAttemptJourney,false);assert.equal(slow.projectedAdmissionMs,2127000);
 assert.throws(()=>run(2100001));assert.equal(fs.existsSync(C.root),false);
});
