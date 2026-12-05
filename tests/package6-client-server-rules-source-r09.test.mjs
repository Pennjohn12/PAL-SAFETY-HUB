// Injected/source only. No SDK imports, hooks, sockets, processes or emulator run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createExecutionFixture,configureStorageRetryBudget} from '../tools/package6-client-server-rules-matrix-r09.mjs';
import {createExecutionFixture as priorFixture} from '../tools/package6-client-server-rules-matrix-r08.mjs';
import {registerOwnedStorage,assertPairedRegistry,clearOwnedStorage,runPairedLifecycle,requireLocalPlan,LOCAL_RULES,digest} from '../tools/package6-client-server-rules-local-host-source-r09.mjs';
const read=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8');
function model(){
  const instance={getInfo:()=>({name:'storage',host:'127.0.0.1',port:9201})};
  const map=new Map([['firestore',{getInfo:()=>({name:'firestore',host:'127.0.0.1',port:8097})}]]);
  const registry={get:k=>map.get(k),set:(k,v)=>map.set(k,v),clear:k=>map.delete(k),listRunning:()=>[...map.keys()],
    getInfo:k=>map.get(k)?.getInfo(),url:k=>{const i=map.get(k)?.getInfo();if(!i)throw Error('missing registry');return new URL(`http://${i.host}:${i.port}/`);}};
  return {registry,instance,map};
}
test('exact storage registration precedes start; paired endpoint and identity fail closed',()=>{
  const {registry,instance,map}=model();assert.throws(()=>registry.url('storage'));
  registerOwnedStorage(registry,instance);assertPairedRegistry(registry,instance);
  assert.equal(registry.url('storage').href,'http://127.0.0.1:9201/');
  assert.throws(()=>registerOwnedStorage(registry,instance));
  map.set('auth',{});assert.throws(()=>assertPairedRegistry(registry,instance));map.delete('auth');
  map.set('storage',{getInfo:instance.getInfo});assert.throws(()=>clearOwnedStorage(registry,instance));
  map.set('storage',instance);clearOwnedStorage(registry,instance);assert.equal(map.has('storage'),false);
  const bad=model();bad.instance.getInfo=()=>({name:'storage',host:'0.0.0.0',port:9201});
  assert.throws(()=>registerOwnedStorage(bad.registry,bad.instance));assert.equal(bad.map.has('storage'),false);
  const host=read('tools/package6-client-server-rules-local-host-r09.mjs');
  assert.match(host,/registerOwnedStorage\(EmulatorRegistry,instance\);\s+await instance.start\(\)/);
  assert.match(host,/matrix:async\(\)=>\{\s+assertPairedRegistry/);
});
test('public Storage retry budgets are zero and required; exact fixture unchanged',()=>{
  const calls=[],storage={maxOperationRetryTime:120000,maxUploadRetryTime:600000,
    setMaxOperationRetryTime(v){calls.push(['operation',v]);this.maxOperationRetryTime=v;},
    setMaxUploadRetryTime(v){calls.push(['upload',v]);this.maxUploadRetryTime=v;}};
  assert.equal(configureStorageRetryBudget(storage),storage);assert.deepEqual(calls,[['operation',0],['upload',0]]);
  assert.throws(()=>configureStorageRetryBudget({}));
  assert.throws(()=>configureStorageRetryBudget({...storage,maxOperationRetryTime:120000,setMaxOperationRetryTime(){}}));
  assert.deepEqual(createExecutionFixture(),priorFixture());
});
test('matrix quiescence is checked before engine close; uncertainty requires whole Job stop',async()=>{
  const calls=[];
  const ports={verify:async()=>{},startFirestore:async()=>({}),readyFirestore:async()=>{},createStorage:async()=>({}),startStorage:async()=>{},readyStorage:async()=>{},
    matrix:async()=>{throw Error('timeout');},postMatrix:async()=>{},quiesceMatrix:async()=>{calls.push('quiesce');throw Error('runner subtree unknown');},
    closeStorage:async()=>calls.push('storage'),closeFirestore:async()=>calls.push('firestore'),proveStopped:async()=>calls.push('proof')};
  await assert.rejects(runPairedLifecycle(ports),/MATRIX_STOP_UNCERTAIN/);assert.deepEqual(calls,['quiesce']);
  calls.length=0;ports.quiesceMatrix=async()=>calls.push('quiesce');
  await assert.rejects(runPairedLifecycle(ports),/timeout/);assert.deepEqual(calls,['quiesce','storage','firestore','proof']);
  calls.length=0;ports.matrix=async()=>0;assert.equal((await runPairedLifecycle(ports)).matrixExitCode,0);
  assert.deepEqual(calls,['quiesce','storage','firestore','proof']);
});
test('r09 plan exact closure, same scope, consumed predecessor and absent fresh root',()=>{
  const plan=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r09.json')),
    prior=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r08.json'));
  assert.equal(requireLocalPlan(plan),plan);
  for(const key of ['ports','matrixMs','supervisorMs','fixture','limits','consoleHelper','internalFirestoreListener','rules','sdkAcquisition','version'])assert.deepEqual(plan[key],prior[key]);
  assert.deepEqual(plan.priorAttempt,{state:'STOPPED_BEFORE_FIXTURE_SEED_AT_STORAGE_REGISTRY_LOOKUP',consumedInvocations:1,planSha256:digest(read('tools/package6-client-server-rules-execution-plan-r08.json'))});
  const runtime=plan.files.filter(row=>plan.sourceEvidence.activeLocalSourcePaths.includes(row.path)).sort((a,b)=>a.path.localeCompare(b.path));
  assert.equal(plan.sourceEvidence.localRuntimeClosureSha256,digest(JSON.stringify(runtime)));
  assert.equal(fs.existsSync(LOCAL_RULES.root),false);
  for(const row of plan.files.filter(row=>row.path.includes('-r09.'))){const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes);assert.equal(digest(bytes),row.sha256);}
});
