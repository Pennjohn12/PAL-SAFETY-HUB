// Source/hash/parse checks only; no host, SDK graph or database is executed.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';
import {buildDocumentJourneyLocalPlanR06} from '../tools/package6-document-journey-runtime-local-plan-r06.mjs';
import {JOURNEY_LOCAL_R06 as C,digest,requireJourneyLocalPlanR06,prepareJourneyLocalGeneratedR06} from '../tools/package6-document-journey-runtime-local-scope-r06.mjs';
import {buildDocumentJourneyNativeSupervisorR06Source,JOURNEY_R06_SUPERVISOR_EDITS} from '../tools/package6-document-journey-native-supervisor-r06-source.mjs';
const plan=buildDocumentJourneyLocalPlanR06();

test('R06 captures current inputs and preserves the consumed R05 operation, security and time bounds',()=>{
 const prior=JSON.parse(fs.readFileSync(plan.predecessor.planPath));assert.equal(digest(fs.readFileSync(plan.predecessor.planPath)),plan.predecessor.planSha256);
 for(const key of ['project','backend','version','hostMs','supervisorMs','ports','fixture','limits','resources','rules','consoleHelper','internalFirestoreListener','diagnostics','syntheticSessions','sourceBudgetGate'])assert.deepEqual(JSON.parse(JSON.stringify(plan[key])),prior[key],key);
 assert.equal(plan.predecessor.deadlineIncreased,false);assert.equal(plan.predecessor.reuseExecutionApproval,false);assert.equal(plan.predecessor.preservedRoot,prior.root);
 const paths=new Set(plan.files.map(row=>row.path));assert.equal(paths.size,plan.files.length);
 for(const row of plan.files){assert.equal(fs.statSync(row.path).size,row.bytes);assert.equal(digest(fs.readFileSync(row.path)),row.sha256,row.path);}
 for(const path of [...plan.sourceEvidence.observedSourceReadPaths,...plan.sourceEvidence.generatedFiles.externalHelpers,C.repo+'/tests/package6-document-journey-runtime-r05.test.mjs'])assert.ok(paths.has(path),path);
 assert.equal(plan.sourceEvidence.retainedServerFiles,3112);assert.equal(plan.sourceEvidence.generatedFiles.count,17);
 assert.equal(fs.existsSync(C.root),false);assert.equal(fs.existsSync(prior.root),true);
 for(const flag of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven'])assert.equal(plan[flag],false);
 assert.equal(plan.executionStatus,'NOT_RUN');assert.equal(plan.approvalStatus,'REQUIRES_NEW_EXACT_USER_APPROVAL');
});

test('R06 generation is clock-independent and rejects missing freeze/session authority without SDK linking',()=>{
 const generated=prepareJourneyLocalGeneratedR06({startedAtMs:1900000000000});
 for(const row of plan.sourceEvidence.generatedFiles.files){const source=generated.files[row.name];assert.equal(Buffer.byteLength(source),row.bytes);assert.equal(digest(source),row.sha256);new vm.SourceTextModule(source);}
 for(const modelCarrier of [undefined,{...plan.modelCarrier,installScannerBeforeNativeFreeze:false},{...plan.modelCarrier,driverRequiresFrozenCarrier:false},{...plan.modelCarrier,sessionTransfer:'AUTO'}])assert.throws(()=>requireJourneyLocalPlanR06({...plan,modelCarrier}));
 assert.equal(requireJourneyLocalPlanR06(plan),plan);assert.equal(fs.existsSync(C.root),false);
});

test('R06 host only moves modeled scanner setup and sanitizes failure evidence; supervisor inverse is exactly R05',()=>{
 const old=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r05.mjs',import.meta.url),'utf8');
 const current=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-host-r06.mjs',import.meta.url),'utf8');
 let inverse=current.replaceAll('R06','R05').replaceAll('r06','r05');
 for(const [before,after]of [
  ['prepareJourneyLocalGeneratedR05,projectJourneyLifecycleEvidence','prepareJourneyLocalGeneratedR05'],
  ['fixture:modeled.fixture,scannerModelSession:modeled.scannerModelSession,','fixture:modeled.fixture,'],
  ['result:projectJourneyLifecycleEvidence(result)','result'],
  ['lifecycle:projectJourneyLifecycleEvidence(lifecycle.diagnostic())','lifecycle:lifecycle.diagnostic()']
 ]){assert.equal(inverse.split(before).length,2);inverse=inverse.replace(before,after);}
 assert.equal(inverse,old);new vm.SourceTextModule(current);
 assert.ok(current.indexOf('const modeled=await createDocumentJourneyModeledPorts')<current.indexOf('native=createDocumentJourneyNativeRuntime'));
 const built=buildDocumentJourneyNativeSupervisorR06Source();let restored=built.source;
 for(const [before,after,count]of [...JOURNEY_R06_SUPERVISOR_EDITS].reverse()){assert.equal(restored.split(after).length,count+1);restored=restored.replaceAll(after,before);}
 assert.equal(restored,fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-run-r05.ps1',import.meta.url),'utf8'));
 assert.equal(Buffer.byteLength(built.source),plan.supervisorGenerated.bytes);assert.equal(digest(built.source),plan.supervisorGenerated.sha256);
 assert.equal(fs.existsSync(C.root),false);
});
