import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {createDocumentJourneyModeledPorts} from '../tools/package6-document-journey-native-direct-runner.mjs';
import {buildDocumentJourneyNativeClientSource} from '../tools/package6-document-journey-native-host-client-source.mjs';
import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
test('isolated modeled provider assembly does not evaluate unrelated payroll CJS service',async()=>{
 const require=createRequire(import.meta.url),file=require.resolve('../functions/sensitive-payroll-review-service');
 assert.equal(require.cache[file],undefined);
 const ports=await createDocumentJourneyModeledPorts({intakeId:'p6document-'+'c'.repeat(32)});
 assert.equal(typeof ports.loadDocumentHost,'function');assert.equal(ports.fixture.users.size,3);
 assert.equal(require.cache[file],undefined);
});
test('native successor retains the exact termination lifecycle without loading native modules',()=>{
 const result=buildDocumentJourneyNativeClientSource();
 const prior=fs.readFileSync(new URL('../tools/package6-document-intake-runtime-native-client.mjs',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const close=prior.slice(prior.indexOf('  function close(){'),prior.indexOf('  return Object.freeze({prepare,close,'));
 assert.ok(result.source.includes(close.split("      if(installed)")[0]));
 assert.match(result.source,/if\(db&&!terminated\)throw Object.assign\(denied\(\),\{primary,jobStopRequired:true/);
 assert.equal(result.manifest.sourceSha256,sha(result.source));
 assert.equal(result.manifest.nativeQualified,false);assert.equal(result.manifest.executionReady,false);
 assert.match(result.source,/runtime=createDocumentJourneyOwnedRuntime/);
 assert.match(result.source,/Object.freeze\(routeDependencies\)/);
 assert.match(result.source,/hostDependencies\(\).*return routeDependencies/);
 assert.doesNotMatch(result.source,/import .*['"]@google-cloud/);
});
test('successor retains loader containment when native termination rejects',async()=>{
 const s=buildDocumentJourneyNativeClientSource().source;
 const close=s.slice(s.indexOf('  function close(){'),s.indexOf('  return Object.freeze({prepare,close,'));
 const harness=new Function('terminate',`let closing,preparing=false,runtime=null,unsafe=false,primary=null,closed=false,terminated=false,restores=0;
 const closure=[],installed=true,providersReady=false,providers={},prototype={terminate},db=Object.create(prototype);
 const own=(o,k)=>Object.getOwnPropertyDescriptor(o,k).value,denied=()=>Error('denied'),fail=()=>{throw denied();};
 const call=name=>{if(name==='close')restores++;if(name==='diagnostic')return {phase:'CLOSED',pending:0,unsafe:false,ownedHookCount:4,restoredHookCount:4};return true;};
 ${close};return {close,state:()=>({restores,closed,terminated})};`);
 const failed=harness(async()=>{throw Error('uncertain');});await assert.rejects(failed.close(),e=>e.jobStopRequired===true);assert.deepEqual(failed.state(),{restores:0,closed:false,terminated:false});
 const clean=harness(async()=>{});await clean.close();assert.deepEqual(clean.state(),{restores:1,closed:true,terminated:true});
});
test('client source refuses altered pinned predecessor',()=>{
 const original=fs.readFileSync(new URL('../tools/package6-document-intake-runtime-native-client.mjs',import.meta.url));
 const changed=Buffer.from(original);changed[0]^=1;
 assert.throws(()=>buildDocumentJourneyNativeClientSource(()=>changed),/DENIED/);
});
test('both native journals use fixed owned root with intact same-module WeakSet admission',async()=>{
 const built=buildDocumentJourneyNativeHostFactoriesSource();
 const source=built.files['package6-document-flow-runtime-plan.mjs'];
 const mod=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
 const input={owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source',scanBucket:'synthetic-scan'};
 const seed=mod.prepareDocumentFlowRuntimePlan(input),journey=mod.prepareDocumentFlowJourneyPlan(input);
 assert.equal(seed.journalFile,built.manifest.journalRoot+'/OWNED_PATHS.ndjson');
 assert.equal(journey.journalFile,built.manifest.journalRoot+'/OWNED_JOURNEY_PATHS.ndjson');
 mod.requireDocumentFlowPlan(seed);mod.requireDocumentFlowJourneyPlan(journey);
 assert.throws(()=>mod.requireDocumentFlowPlan({...seed}));
 assert.throws(()=>mod.requireDocumentFlowJourneyPlan(seed));
 assert.equal(journey.maxApplicationWrites,31);assert.equal(journey.maxApplicationDocumentPaths,13);
 assert.equal(built.manifest.files.find(f=>f.name==='package6-document-flow-runtime-plan.mjs').sha256,sha(source));
});
