// Focused source/injected checks. Never imports SDKs or opens any socket.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import {allowedConnect as oldConnect} from '../tools/package6-client-server-rules-local-host-source-r09.mjs';
import {allowedConnect,LOCAL_RULES,requireLocalPlan,digest} from '../tools/package6-client-server-rules-local-host-source-r10.mjs';
import {failureReceipt,requirePriorFirestoreResult,createExecutionFixture} from '../tools/package6-client-server-rules-matrix-r10.mjs';
import {createExecutionFixture as previousFixture} from '../tools/package6-client-server-rules-matrix-r09.mjs';
const read=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8');

test('actual built-in HTTP Agent produces inert null pipe path before a socket can open',async()=>{
  const captured=[],agent=new http.Agent();
  agent.createConnection=(options,callback)=>{captured.push(options);callback(new Error('OFFLINE_CAPTURE_NO_SOCKET'));};
  try{
    const req=http.request({protocol:'http:',hostname:'127.0.0.1',port:'8097',
      path:'/v1/projects/demo-pal-p6-same-version-r01/databases/(default)/documents/users/synthetic',method:'GET',agent});
    await new Promise((resolve,reject)=>{req.once('error',e=>e.message==='OFFLINE_CAPTURE_NO_SOCKET'?resolve():reject(e));req.end();});
    assert.equal(captured.length,1);assert.equal(captured[0].path,null);
    assert.equal(oldConnect(captured[0]),false);assert.equal(allowedConnect(captured[0]),true);
    // Agent can retain an empty per-origin array after a refused connection.
    // Inspect actual socket objects, not that bookkeeping key.
    assert.equal(Object.values(agent.sockets).flat().length,0);
    assert.equal(Object.values(agent.freeSockets).flat().length,0);
  }finally{agent.destroy();}
});
test('null-path compatibility never grants pipes, fds, other ports or external hosts',()=>{
  for(const port of [8097,8098,9151,9201])for(const path of [undefined,null])assert.equal(allowedConnect({host:'127.0.0.1',port,path}),true);
  for(const patch of [{path:''},{path:'\\\\.\\pipe\\x'},{path:'/tmp/socket'},{path:false},{fd:3},{host:'localhost'},
    {host:'::1'},{host:'example.invalid'},{port:443},{port:50511}])assert.equal(allowedConnect({host:'127.0.0.1',port:8097,path:null,...patch}),false);
});
test('bounded failure receipts reveal phase/counts only, never getter or request secrets',()=>{
  let touched=false;const error={message:'private secret',cause:{url:'sensitive'},get code(){touched=true;throw Error('getter');}};
  assert.deepEqual(failureReceipt(error,'STORAGE',48,0),{phase:'STORAGE',storageCasesCompleted:48,ordinaryFlowsCompleted:0,
    code:'UNCLASSIFIED',firestoreCasesRun:0,retainedR09FirestoreCases:258});assert.equal(touched,false);
  assert.equal(failureReceipt({code:'storage/unauthorized'},'STORAGE',48,0).code,'storage/unauthorized');
  assert.equal(failureReceipt({code:'private'},'STORAGE',48,0).code,'UNCLASSIFIED');
  assert.throws(()=>failureReceipt({},'SECRET',0,0));assert.throws(()=>failureReceipt({},'STORAGE',489,0));
});
test('R09 receipt remains immutable and passing Firestore work is reused, not replayed',()=>{
  assert.equal(requirePriorFirestoreResult(),258);assert.throws(()=>requirePriorFirestoreResult(()=>Buffer.from('{}')));
  assert.deepEqual(createExecutionFixture(),previousFixture());
  const matrix=read('tools/package6-client-server-rules-matrix-r10.mjs');
  assert.ok(!matrix.includes('existingMatrixActors.includes'));
  assert.ok(!matrix.includes('P6_SAME_VERSION_FIRESTORE_CASES_258_PASS'));
  assert.ok(matrix.includes('P6_SAME_VERSION_FIRESTORE_CASES_258_PRIOR_R09_REUSED'));
  assert.ok(matrix.includes('P6_SAME_VERSION_EXACT_FIXTURE_CLEANUP_PASS'));
});
test('R10 plan pins current source, retained result and unchanged narrow resource envelope',()=>{
  const plan=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r10.json')),
    prior=JSON.parse(read('tools/package6-client-server-rules-execution-plan-r09.json'));
  assert.equal(requireLocalPlan(plan),plan);assert.equal(fs.existsSync(LOCAL_RULES.root),false);
  for(const key of ['ports','matrixMs','supervisorMs','fixture','limits','consoleHelper','internalFirestoreListener','rules','sdkAcquisition','version'])assert.deepEqual(plan[key],prior[key]);
  assert.equal(plan.executionPhase,'STORAGE_AND_ORDINARY_WORKFLOWS_ONLY');
  const runtime=plan.files.filter(row=>plan.sourceEvidence.activeLocalSourcePaths.includes(row.path)).sort((a,b)=>a.path.localeCompare(b.path));
  assert.equal(digest(JSON.stringify(runtime)),plan.sourceEvidence.localRuntimeClosureSha256);
  for(const row of plan.files.filter(row=>row.path.includes('-r10.')||row.path.endsWith('execution-result-r09.json'))){
    const bytes=fs.readFileSync(row.path);assert.equal(bytes.length,row.bytes);assert.equal(digest(bytes),row.sha256);}
  assert.throws(()=>requireLocalPlan({...plan,retainedFirestoreCases:0}));
  assert.throws(()=>requireLocalPlan({...plan,executionPhase:'ALL_AGAIN'}));
  const host=read('tools/package6-client-server-rules-local-host-r10.mjs'),runner=read('tools/package6-client-server-rules-local-run-r10.ps1');
  assert.ok(host.includes('P6_SAME_VERSION_FIRESTORE_CASES_258_PRIOR_R09_REUSED'));
  assert.ok(runner.includes("$plan.executionPhase -cne 'STORAGE_AND_ORDINARY_WORKFLOWS_ONLY'"));
  assert.ok(runner.includes("if(Test-Path -LiteralPath $root){throw 'ROOT_OCCUPIED'}"));
});
