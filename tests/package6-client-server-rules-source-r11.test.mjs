// Source/injected checks only: no SDK import, sockets, service or fixture data.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createActorSessions,createWorkBudget,MATRIX_BUDGET,createExecutionFixture,failureReceipt} from '../tools/package6-client-server-rules-matrix-r11.mjs';
import {createExecutionFixture as previousFixture} from '../tools/package6-client-server-rules-matrix-r10.mjs';
import {requireLocalPlan,LOCAL_RULES,digest} from '../tools/package6-client-server-rules-local-host-source-r11.mjs';
const read=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8');
function fakeEnvironment(){
  const calls=[];
  const context=(uid,claims)=>{const storage={setMaxOperationRetryTime(n){this.maxOperationRetryTime=n;},setMaxUploadRetryTime(n){this.maxUploadRetryTime=n;}};
    const c={uid,claims,storage(bucket){assert.equal(bucket,'gs://synthetic');return storage;}};calls.push(c);return c;};
  return {calls,authenticatedContext:(uid,claims)=>context(uid,claims),unauthenticatedContext:()=>context(null,null)};
}
test('488 fixed cases reuse exact actor sessions without changing fixtures or permission assertions',()=>{
  const fixture=createExecutionFixture();assert.deepEqual(fixture,previousFixture());
  const env=fakeEnvironment(),sessions=createActorSessions(env,fixture.actors,'gs://synthetic'),seen=new Map();
  for(const row of fixture.storage.cases){const session=sessions.get(row.actor);
    if(seen.has(row.actor))assert.equal(session,seen.get(row.actor));else seen.set(row.actor,session);
    assert.equal(session.storage.maxOperationRetryTime,0);assert.equal(session.storage.maxUploadRetryTime,0);}
  assert.equal(env.calls.length,new Set(fixture.storage.cases.map(row=>row.actor)).size);
  assert.equal(sessions.size(),env.calls.length);assert.ok(env.calls.length<20);
  const source=read('tools/package6-client-server-rules-matrix-r11.mjs');
  assert.ok(source.includes("await requirePermissionResult(work,row.expected,'storage')"));
  assert.ok(!source.includes('storageFor(context(actor))'));
});
test('session reuse cannot merge claims, accept unknown actors or silently adopt identity drift',()=>{
  const actors=[{role:'first',uid:'same',claims:{level:1}},{role:'second',uid:'same',claims:{level:2}},{role:'anonymous'}],env=fakeEnvironment();
  const sessions=createActorSessions(env,actors,'gs://synthetic');
  assert.notEqual(sessions.get('first'),sessions.get('second'));assert.equal(env.calls.length,2);
  assert.deepEqual(env.calls.map(x=>x.claims.level),[1,2]);
  assert.notEqual(env.calls[0].claims,actors[0].claims);
  assert.throws(()=>sessions.get('admin'));assert.equal(env.calls.length,2);
  assert.equal(sessions.get('anonymous').context.uid,null);
  actors[0].claims.level=3;assert.throws(()=>sessions.get('first'));assert.equal(env.calls.length,3);
  assert.throws(()=>createActorSessions(env,[{role:'x'},{role:'x'}],'gs://synthetic'));
});
test('quiescent work cutoff reserves cleanup, reports finite counts and stays below hard deadlines',async()=>{
  let now=0;const budget=createWorkBudget(()=>now),events=[];
  try{budget.check();events.push('request');await Promise.resolve();events.push('request-settled');
    now=149999;budget.check();now=150000;budget.check();events.push('forbidden-next-request');
  }catch(error){assert.equal(error.code,'P6_WORK_BUDGET_EXHAUSTED');
    assert.equal(failureReceipt(error,'STORAGE',10,0).code,'P6_WORK_BUDGET_EXHAUSTED');events.push('budget-stop');
  }finally{events.push('cleanup');}
  assert.deepEqual(events,['request','request-settled','budget-stop','cleanup']);
  assert.ok(MATRIX_BUDGET.workMs<MATRIX_BUDGET.testMs&&MATRIX_BUDGET.testMs<MATRIX_BUDGET.hostMatrixMs);
  assert.ok(MATRIX_BUDGET.hostMatrixMs<LOCAL_RULES.hostMs&&LOCAL_RULES.hostMs<LOCAL_RULES.supervisorMs);
  let t=5;const regressing=createWorkBudget(()=>t);t=4;assert.throws(()=>regressing.check());
  const source=read('tools/package6-client-server-rules-matrix-r11.mjs');
  assert.ok(source.indexOf('await recordObject(row.path,body,type)')<source.indexOf('storageCases++;progress()'));
  assert.ok(source.includes('P6_SAME_VERSION_EXACT_FIXTURE_CLEANUP_PASS'));
  assert.ok(!source.includes('Promise.race'));
});
test('R11 exact plan retains prior results and original four-minute resource authority',()=>{
  const plan=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r11.json'));
  const prior=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r10.json'));
  assert.equal(requireLocalPlan(plan),plan);assert.equal(fs.existsSync(LOCAL_RULES.root),false);
  for(const key of ['ports','supervisorMs','fixture','limits','consoleHelper','internalFirestoreListener','rules','sdkAcquisition','version'])assert.deepEqual(plan[key],prior[key]);
  assert.equal(plan.matrixMs,195000);assert.deepEqual(plan.matrixBudget,MATRIX_BUDGET);
  assert.equal(plan.retainedFirestoreCases,258);assert.equal(plan.immediatePriorAttempt.cleanupConfirmed,false);
  for(const row of plan.files.filter(row=>row.path.includes('-r11.')||row.path.includes('execution-result-r10.json')||row.path.includes('execution-result-r09.json'))){
    const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes);assert.equal(digest(bytes),row.sha256);}
  const runtime=plan.files.filter(row=>plan.sourceEvidence.activeLocalSourcePaths.includes(row.path)).sort((a,b)=>a.path.localeCompare(b.path));
  assert.equal(digest(JSON.stringify(runtime)),plan.sourceEvidence.localRuntimeClosureSha256);
  assert.throws(()=>requireLocalPlan({...plan,matrixBudget:{...plan.matrixBudget,workMs:190000}}));
  assert.throws(()=>requireLocalPlan({...plan,supervisorMs:300000}));
  const runner=read('tools/package6-client-server-rules-local-run-r11.ps1');
  assert.ok(runner.includes("if(Test-Path -LiteralPath $root){throw 'ROOT_OCCUPIED'}"));
  assert.ok(runner.includes('$plan.matrixBudget.workMs -ne 150000'));
  assert.ok(runner.includes("if($clock.ElapsedMilliseconds -ge 225000){throw 'SUPERVISOR_TIMEOUT'}"));
});
