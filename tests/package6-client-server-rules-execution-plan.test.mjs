// Final preparation checks only; never invoke the supervisor or import a SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {LOCAL_RULES as C,LOCAL_SOURCE_FILES,requireLocalPlan} from '../tools/package6-client-server-rules-local-host-source.mjs';
import {collectLocalSourceClosure,sourcePin} from '../tools/package6-client-server-rules-execution-plan.mjs';
import {createExecutionFixture} from './security-emulator/package6-client-server-rules-matrix.mjs';
const read=()=>JSON.parse(fs.readFileSync(new URL('../tools/package6-client-server-rules-execution-plan.json',import.meta.url)));
test('final prepared plan pins the complete local closure and currently approved dependency receipts',()=>{
  const p=requireLocalPlan(read()),pins=new Map(p.files.map(v=>[v.path,v]));
  for(const name of LOCAL_SOURCE_FILES)assert.ok(pins.has(C.repo+'/'+name));
  for(const pin of collectLocalSourceClosure([p.matrix,C.repo+'/tools/package6-client-server-rules-local-host.mjs']))assert.deepEqual(pins.get(pin.path),pin);
  for(const pin of p.files.filter(v=>!v.path.startsWith('C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/')))assert.deepEqual(sourcePin(pin.path),pin);
  assert.equal(p.sourceEvidence.installedCliSourceFiles,8010);assert.equal(p.sourceEvidence.sdkInventoryFiles,8171);
  assert.equal(p.executionStatus,'NOT_RUN');assert.equal(p.approvalStatus,'REQUIRES_EXACT_USER_APPROVAL');assert.equal(p.checklistComplete,false);
});
test('approved-run proposal uses exact synthetic slots and cannot imply server/deployed acceptance',()=>{
  const p=read(),fixture=createExecutionFixture();assert.deepEqual(p.fixture.expected,fixture.expected);
  assert.deepEqual(p.fixture.firestorePaths,fixture.firestore.paths);assert.deepEqual(p.fixture.storagePaths,fixture.storage.paths);
  assert.equal(p.fixture.firestorePaths.length,33);assert.equal(p.fixture.storagePaths.length,12);
  assert.equal(p.limits.attempts,1);assert.equal(p.supervisorMs,240000);assert.equal(p.matrixMs,120000);
  for(const key of ['externalNetwork','credentials','nativeBrowser','realSignIn','serverSdkOrHttp','cloud','deployment','configuredRulesChanged','existingRootCleanup'])assert.equal(p.limits[key],false);
  for(const changed of [{...p,version:'0'.repeat(64)},{...p,matrixMs:120001},{...p,files:p.files.filter(v=>v.path!==p.matrix)}])assert.throws(()=>requireLocalPlan(changed));
});
