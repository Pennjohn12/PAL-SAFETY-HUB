// Source preparation only: no SDK evaluation, backend or runtime root creation.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';
import {buildDocumentJourneyLocalPlanR09} from '../tools/package6-document-journey-runtime-local-plan-r09.mjs';
import {JOURNEY_LOCAL_R09 as C,digest,requireJourneyLocalPlanR09,prepareJourneyLocalGeneratedR09} from '../tools/package6-document-journey-runtime-local-scope-r09.mjs';
import {prepareJourneyLocalGeneratedR08} from '../tools/package6-document-journey-runtime-local-scope-r08.mjs';
import {buildDocumentJourneyNativeSupervisorR09Source,JOURNEY_R09_SUPERVISOR_EDITS} from '../tools/package6-document-journey-native-supervisor-r09-source.mjs';
const plan=buildDocumentJourneyLocalPlanR09(),read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8');
test('R09 preserves all R08 budgets/security while pinning the failed exit receipts and new terminal helper',()=>{
 const prior=JSON.parse(fs.readFileSync(plan.predecessor.planPath));
 for(const key of ['project','backend','version','hostMs','supervisorMs','ports','fixture','limits','resources','rules','consoleHelper','internalFirestoreListener','diagnostics','syntheticSessions','modelCarrier','transportReadIdentity','sourceBudgetGate','timingBasis'])assert.deepEqual(JSON.parse(JSON.stringify(plan[key])),prior[key],key);
 assert.equal(plan.predecessor.deadlineIncreased,false);assert.equal(plan.predecessor.reuseExecutionApproval,false);assert.equal(plan.predecessor.preservedRoot,prior.root);
 assert.equal(plan.closureBasis.hostJourneyPassed,true);assert.equal(plan.closureBasis.overallPassed,false);
 const paths=new Set(plan.files.map(r=>r.path));assert.equal(paths.size,plan.files.length);
 for(const row of plan.files){const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes,row.path);assert.equal(digest(bytes),row.sha256,row.path);}
 for(const p of [...plan.sourceEvidence.observedSourceReadPaths,...plan.sourceEvidence.generatedFiles.externalHelpers,...plan.closureBasis.receiptPins.map(r=>r.path),C.repo+'/'+plan.terminalCompletion.helper])assert.ok(paths.has(p),p);
 assert.equal(plan.sourceEvidence.retainedServerFiles,3112);assert.equal(fs.existsSync(C.root),false);assert.equal(fs.existsSync(prior.root),true);
 for(const flag of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven'])assert.equal(plan[flag],false);
 assert.equal(plan.executionStatus,'NOT_RUN');assert.equal(plan.approvalStatus,'REQUIRES_NEW_EXACT_USER_APPROVAL');
});
test('R09 generated source changes only fresh journal root; timing, session and retry guards still reject drift',()=>{
 const current=prepareJourneyLocalGeneratedR09({startedAtMs:1900000000000}),prior=prepareJourneyLocalGeneratedR08({startedAtMs:1900000000000}),inverse={...current.files};
 for(const {name,before,after,count}of [...current.manifest.adaptation.edits].reverse()){assert.equal(inverse[name].split(after).length,count+1);inverse[name]=inverse[name].replaceAll(after,before);}assert.deepEqual(inverse,prior.files);
 for(const row of plan.sourceEvidence.generatedFiles.files){const source=current.files[row.name];assert.equal(Buffer.byteLength(source),row.bytes);assert.equal(digest(source),row.sha256);new vm.SourceTextModule(source);}
 for(const change of [{hostMs:2200000},{terminalCompletion:{...plan.terminalCompletion,actualOwnedStopStillRequired:false}},{sourceBudgetGate:{...plan.sourceBudgetGate,empiricalFloorMs:0}},{transportReadIdentity:{...plan.transportReadIdentity,automaticRetryAllowed:true}},{syntheticSessions:{...plan.syntheticSessions,tokenLifetimeSeconds:2100}}])assert.throws(()=>requireJourneyLocalPlanR09({...plan,...change}));
 assert.equal(requireJourneyLocalPlanR09(plan),plan);
});
test('R09 host changes only successful flush/exit and identity; supervisor owned-stop gates are byte-identical',()=>{
 const host=read('package6-document-journey-runtime-local-host-r09.mjs');new vm.SourceTextModule(host);
 const inverseHost=host.replace("import {flushSuccessfulCompletion} from './package6-document-journey-exit-r09-helper.mjs';\r\n",'')
  .replace("if(!result.ok||result.jobStopRequired)fail('LIFECYCLE');","if(!result.ok||result.jobStopRequired)fail('LIFECYCLE');process.stdout.write('P6_JOURNEY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\\n');")
  .replace('main().then(()=>flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout}),','main().then(()=>{process.exitCode=0;},')
  .replaceAll('R09','R08').replaceAll('r09','r08');
 assert.equal(inverseHost,read('package6-document-journey-runtime-local-host-r08.mjs'));
 const built=buildDocumentJourneyNativeSupervisorR09Source();let inverse=built.source;
 for(const [before,after,count]of [...JOURNEY_R09_SUPERVISOR_EDITS].reverse()){assert.equal(inverse.split(after).length,count+1);inverse=inverse.replaceAll(after,before);}
 assert.equal(inverse,read('package6-document-journey-runtime-local-run-r08.ps1'));assert.equal(digest(built.source),plan.supervisorGenerated.sha256);assert.equal(Buffer.byteLength(built.source),plan.supervisorGenerated.bytes);
 assert.equal(built.manifest.activeWatchdogMs,2137000);assert.equal(built.manifest.jobStopMs,10000);assert.equal(fs.existsSync(C.root),false);
});
