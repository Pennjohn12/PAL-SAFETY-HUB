// Focused successor SOURCE checks only. No SDK, hooks, process, listener or rules execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildClientServerRulesCompatibility,COMPATIBILITY_INPUT_PINS} from '../tools/package6-client-server-rules-compatibility-r08.mjs';
import {COMPATIBILITY_INPUT_PINS as OLD_INPUTS} from '../tools/package6-client-server-rules-compatibility.mjs';
import {createExecutionFixture} from '../tools/package6-client-server-rules-matrix-r08.mjs';
import {createExecutionFixture as oldFixture} from './security-emulator/package6-client-server-rules-matrix.mjs';
import {LOCAL_RULES,requireLocalPlan} from '../tools/package6-client-server-rules-local-host-source-r08.mjs';
const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
const hash=value=>createHash('sha256').update(value).digest('hex');
test('only approved browser pin changes snapshot; rules and exact fixture remain unchanged',()=>{
  const prior=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r07.json')),snapshot=buildClientServerRulesCompatibility();
  assert.equal(snapshot.manifest.versionSha256,LOCAL_RULES.version);assert.notEqual(LOCAL_RULES.version,prior.version);
  assert.deepEqual({firestore:snapshot.rules,storage:snapshot.storage},prior.rules);
  for(const [name,pin]of Object.entries(OLD_INPUTS))if(name!=='assets/js/security/sensitive-document-journey.js')assert.deepEqual(COMPATIBILITY_INPUT_PINS[name],pin);
  assert.equal(snapshot.manifest.inputs.length,18);assert.equal(snapshot.manifest.outputs.length,57);
  assert.deepEqual(createExecutionFixture(),oldFixture());assert.equal(hash(JSON.stringify(createExecutionFixture())),prior.fixture.logicalSha256);
});
test('r08 matrix is old executable behavior with version/import and acquisition-identity binding only',()=>{
  let next=read('tools/package6-client-server-rules-matrix-r08.mjs');
  next=next.replace("const SAME_VERSION='"+LOCAL_RULES.version+"';\n",'')
    .replaceAll("'./package6-","'../../tools/package6-")
    .replace('package6-client-server-rules-compatibility-r08.mjs','package6-client-server-rules-compatibility.mjs')
    .replace('SAME_VERSION as SDK_ACQUISITION_VERSION','SAME_VERSION')
    .replace('    assert.equal(loaded.sourceVersion,SDK_ACQUISITION_VERSION);\n','');
  assert.equal(next.replaceAll('\r\n','\n'),read('tests/security-emulator/package6-client-server-rules-matrix.mjs').replaceAll('\r\n','\n'));
  assert.equal(read('tests/security-emulator/package6-client-server-rules-r08.emulator.test.mjs'),
    read('tests/security-emulator/package6-client-server-rules-r07.emulator.test.mjs').replace("'./package6-client-server-rules-matrix.mjs'","'../../tools/package6-client-server-rules-matrix-r08.mjs'"));
});
test('plan retains bounds and historical dependency identity; predecessor is unrun not consumed',()=>{
  const plan=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r08.json')),
    old=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r07.json'));
  assert.equal(requireLocalPlan(plan),plan);
  for(const key of ['ports','matrixMs','supervisorMs','fixture','limits','consoleHelper','internalFirestoreListener','rules'])assert.deepEqual(plan[key],old[key]);
  assert.deepEqual(plan.priorAttempt,{state:'SUPERSEDED_UNRUN_SOURCE_CHANGED',consumedInvocations:0,planSha256:hash(read('tools/package6-client-server-rules-execution-plan-r07.json'))});
  assert.equal(plan.sdkAcquisition.sourceVersion,old.version);assert.equal(plan.sdkAcquisition.currentRuntimeSourceVersion,LOCAL_RULES.version);
  const runtime=plan.files.filter(row=>plan.sourceEvidence.activeLocalSourcePaths.includes(row.path)).sort((a,b)=>a.path.localeCompare(b.path));
  assert.equal(plan.sourceEvidence.localSourceFiles,runtime.length);
  assert.equal(plan.sourceEvidence.localRuntimeClosureSha256,hash(JSON.stringify(runtime)));
  assert.notEqual(plan.sourceEvidence.localRuntimeClosureSha256,old.sourceEvidence.localRuntimeClosureSha256);
  assert.throws(()=>requireLocalPlan({...plan,sdkAcquisition:{...plan.sdkAcquisition,sourceVersion:LOCAL_RULES.version}}));
  assert.equal(fs.existsSync(LOCAL_RULES.root),false);
  for(const row of plan.files.filter(row=>row.path.includes('-r08.')||row.path.endsWith('sensitive-document-journey.js'))){
    const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes);assert.equal(hash(bytes),row.sha256);
  }
});
