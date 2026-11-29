// New successor qualification is source/hash/parse only, never native execution.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';
import {buildDocumentJourneyLocalPlanR07} from '../tools/package6-document-journey-runtime-local-plan-r07.mjs';
import {JOURNEY_LOCAL_R07 as C,digest,requireJourneyLocalPlanR07,prepareJourneyLocalGeneratedR07} from '../tools/package6-document-journey-runtime-local-scope-r07.mjs';
import {prepareJourneyLocalGeneratedR06} from '../tools/package6-document-journey-runtime-local-scope-r06.mjs';
import {buildDocumentJourneyNativeSupervisorR07Source,JOURNEY_R07_SUPERVISOR_EDITS} from '../tools/package6-document-journey-native-supervisor-r07-source.mjs';
const plan=buildDocumentJourneyLocalPlanR07();
test('R07 pins the exact current source closure and retains all R06 operation/security/time limits',()=>{
 const prior=JSON.parse(fs.readFileSync(plan.predecessor.planPath));assert.equal(digest(fs.readFileSync(plan.predecessor.planPath)),plan.predecessor.planSha256);
 for(const key of ['project','backend','version','hostMs','supervisorMs','ports','fixture','limits','resources','rules','consoleHelper','internalFirestoreListener','diagnostics','syntheticSessions','sourceBudgetGate','modelCarrier'])assert.deepEqual(JSON.parse(JSON.stringify(plan[key])),prior[key],key);
 assert.equal(plan.predecessor.deadlineIncreased,false);assert.equal(plan.predecessor.reuseExecutionApproval,false);assert.equal(plan.predecessor.preservedRoot,prior.root);
 const paths=new Set(plan.files.map(row=>row.path));assert.equal(paths.size,plan.files.length);
 for(const row of plan.files){const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes);assert.equal(digest(bytes),row.sha256,row.path);}
 for(const path of [...plan.sourceEvidence.observedSourceReadPaths,...plan.sourceEvidence.generatedFiles.externalHelpers])assert.ok(paths.has(path),path);
 assert.ok(paths.has(C.repo+'/tools/package6-document-journey-transaction-read-source.mjs'));assert.ok(paths.has(C.repo+'/tests/package6-document-journey-transaction-read-source.test.mjs'));
 assert.equal(plan.sourceEvidence.retainedServerFiles,3112);assert.equal(fs.existsSync(C.root),false);assert.equal(fs.existsSync(prior.root),true);
 for(const flag of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven'])assert.equal(plan[flag],false);
 assert.equal(plan.executionStatus,'NOT_RUN');assert.equal(plan.approvalStatus,'REQUIRES_NEW_EXACT_USER_APPROVAL');
});
test('R07 changes only transaction-read association and fresh root; complete generated inverse equals R06',()=>{
 const current=prepareJourneyLocalGeneratedR07({startedAtMs:1900000000000}),prior=prepareJourneyLocalGeneratedR06({startedAtMs:1900000000000}),inverse={...current.files};
 for(const {name,before,after,count}of [...current.manifest.adaptation.edits].reverse()){assert.equal(inverse[name].split(after).length,count+1);inverse[name]=inverse[name].replace(after,()=>before);}assert.deepEqual(inverse,prior.files);
 for(const row of plan.sourceEvidence.generatedFiles.files){const source=current.files[row.name];assert.equal(Buffer.byteLength(source),row.bytes);assert.equal(digest(source),row.sha256);new vm.SourceTextModule(source);}
 for(const transportReadIdentity of [undefined,{...plan.transportReadIdentity,automaticRetryAllowed:true},{...plan.transportReadIdentity,completedStartRequired:false},{...plan.transportReadIdentity,stableContinuationTokenRequired:false}])assert.throws(()=>requireJourneyLocalPlanR07({...plan,transportReadIdentity}));
 assert.equal(requireJourneyLocalPlanR07(plan),plan);assert.equal(fs.existsSync(C.root),false);
});
test('R07 host and supervisor change attempt identifiers only, preserving refusal and owned shutdown',()=>{
 const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8');
 const host=read('package6-document-journey-runtime-local-host-r07.mjs');assert.equal(host.replaceAll('R07','R06').replaceAll('r07','r06'),read('package6-document-journey-runtime-local-host-r06.mjs'));new vm.SourceTextModule(host);
 const built=buildDocumentJourneyNativeSupervisorR07Source();let inverse=built.source;
 for(const [before,after,count]of [...JOURNEY_R07_SUPERVISOR_EDITS].reverse()){assert.equal(inverse.split(after).length,count+1);inverse=inverse.replaceAll(after,before);}
 assert.equal(inverse,read('package6-document-journey-runtime-local-run-r06.ps1'));assert.equal(digest(built.source),plan.supervisorGenerated.sha256);assert.equal(Buffer.byteLength(built.source),plan.supervisorGenerated.bytes);assert.equal(fs.existsSync(C.root),false);
});
