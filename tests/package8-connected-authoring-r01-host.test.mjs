// Socket-free lifecycle, clock, IO and source checks only. No host invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {C,loopbackOptions} from '../tools/package8-connected-authoring-r01-scope.mjs';
import {connectedHostBudget,closeConnectedResources,createEvidenceWriter,createConnectedOperationLease} from '../tools/package8-connected-authoring-r01-host.mjs';

test('operation lease latches deadline fatal or closure and cannot revive when a clock moves back',()=>{
  let clock=1;const lease=createConnectedOperationLease(()=>clock,100);
  lease.assertActive();clock=100;assert.throws(lease.assertActive,/LEASE_REVOKED/);
  clock=2;assert.throws(lease.assertActive,/LEASE_REVOKED/);assert.equal(lease.reason(),'DEADLINE_OR_CLOCK');
  lease.revoke('LATER_REASON');assert.equal(lease.reason(),'DEADLINE_OR_CLOCK');
  for(const reason of ['FATAL_OUTPUT_CAP','RESOURCE_CLOSURE']){const revoked=createConnectedOperationLease(()=>0,100);revoked.revoke(reason);
    assert.throws(revoked.assertActive,/LEASE_REVOKED/);assert.equal(revoked.reason(),reason);}
});
test('budget handshake preserves30second closure inside host190second ceiling and detects stale clock',()=>{
  let clock=500;const hash='a'.repeat(64),b=connectedHostBudget(`GO ${hash} 60000\n`,hash,()=>clock);
  assert.equal(b.budget,60000);assert.equal(b.primaryMs,30000);clock+=29999;assert.equal(b.elapsed(),29999);
  for(const value of [0,30000,190001,240000])assert.throws(()=>connectedHostBudget(`GO ${hash} ${value}\n`,hash),/GO/);
  assert.throws(()=>connectedHostBudget(`GO ${'b'.repeat(64)} 60000\n`,hash),/GO/);clock=499;assert.throws(()=>b.elapsed(),/CLOCK/);
});
test('closure attempts SDK, app and backend independently and preserves each outcome',async()=>{
  const calls=[],limits=[];const within=async(p,ms)=>{limits.push(ms);return p;};
  const r=await closeConnectedResources({sdk:async()=>{calls.push('sdk');throw Error('primary detail');},
    app:async()=>{calls.push('app');},backend:async()=>{calls.push('backend');}},()=>30000,within);
  assert.deepEqual(calls,['sdk','app','backend']);assert.deepEqual(limits,[10000,10000,10000]);
  assert.deepEqual(r,{sdk:'failed',app:'closed',backend:'closed',ok:false});
  const success=await closeConnectedResources({sdk:async()=>{},app:async()=>{},backend:async()=>{}},()=>9000,async(p,ms)=>{assert.equal(ms,9000);return p;});
  assert.equal(success.ok,true);
});
test('expired closure budget cannot turn failure into success or initiate unbounded close',async()=>{
  let calls=0;const action=()=>{calls++;};const r=await closeConnectedResources({sdk:action,app:action,backend:action},()=>0,async p=>p);
  assert.equal(calls,0);assert.deepEqual(r,{sdk:'failed',app:'failed',backend:'failed',ok:false});
});
test('bounded evidence reserves result metadata and separately caps snapshot envelope',()=>{
  const calls=[],io={writeFileSync:(...a)=>calls.push(a),appendFileSync:(...a)=>calls.push(a)},write=createEvidenceWriter(io,'synthetic');
  write('phases.jsonl','x'.repeat(C.metadataBytes-4096),true);
  assert.throws(()=>write('children.jsonl','x',true),/METADATA_CAP/);
  write('host-result.json','x'.repeat(4096));write('final-owned-records.json','x'.repeat(C.snapshotBytes));
  assert.throws(()=>write('final-owned-records.json','x'.repeat(C.snapshotBytes+1)),/SNAPSHOT_BOUND/);
  assert.throws(()=>write('../escape','x'),/EVIDENCE_PATH/);assert.equal(calls.length,3);
});
test('current79 host uses exact new matrix, disabled execution gate and fail-closed transport',()=>{
  const host=fs.readFileSync(new URL('../tools/package8-connected-authoring-r01-host.mjs',import.meta.url),'utf8');
  for(const text of ['PAL_APPROVED_P8_CONNECTED_AUTHORING','JR_ONE_RUN','runConnectedAuthoringMatrix','PACKAGE_8_CURRENT_DELIVERY_SOURCE_R03.json',
    "kind:'CONNECTED_AUTHORING_R01'",'primary,closure,accepted','closeConnectedResources','flushSuccessfulCompletion','RESOURCE_PIN','TLS_DENIED','UDP_DENIED','PROCESS_DENIED'])assert.ok(host.includes(text),text);
  assert.equal(host.includes('runCurrentRecoveryMatrix'),false);assert.equal(host.includes('process.exitCode=0'),false);
  assert.ok(host.includes("if(closing){if(elapsed()>=budget)fail('CLOSURE_EXPIRED');}else active();"));
  assert.ok(host.includes('owner:plan.owner,assertActive:active}'));
  assert.ok(host.indexOf('unsafe=true;closing=true;')<host.indexOf('const closure=await closeConnectedResources('));
  assert.equal(C.snapshotBytes,131072);assert.equal(C.hostMs,190000);assert.equal(C.matrixMs,130000);
  assert.throws(()=>loopbackOptions([{host:'example.com',port:8095}]),/SCOPE_DENIED/);
  assert.deepEqual(loopbackOptions([{host:'127.0.0.1',port:8095}]),[{host:'127.0.0.1',port:8095},undefined]);
});
test('plan preparation owns no JSON write and binds79outputs/fourteenpaths/sixcases rather than historical acceptance',()=>{
  const plan=fs.readFileSync(new URL('../tools/package8-connected-authoring-r01-plan.mjs',import.meta.url),'utf8');
  assert.equal(plan.includes('fs.writeFileSync'),false);assert.ok(plan.includes('buildConnectedAuthoringPlan'));
  assert.ok(plan.includes('currentSourceFiles:79'));assert.ok(plan.includes('records:14,creates:14,updates:0,cases:6'));
  assert.ok(plan.includes('approved:false,approvalReady:false'));assert.ok(plan.includes('historicalRuntimePinsNotAcceptance:true'));
  assert.ok(plan.includes('inputs.length!==100'));assert.ok(plan.includes("inputNames.has('projects.html')"));
  assert.ok(plan.includes('pin(C.repo+\'/\'+input.path,input)'));
  assert.ok(plan.includes('browserNames.length!==7'));assert.ok(plan.includes("inputNames.has(hostBlockPath)"));
  assert.ok(plan.includes('for(const name of focusedTestPaths)pin(C.repo+\'/\'+name)'));
  for(const name of ['package8-connected-authoring-r01-host.test.mjs','package8-connected-authoring-r01.test.mjs',
    'package8-connected-authoring-supervisor-r01.test.ps1'])assert.ok(plan.includes(name));
  assert.ok(plan.includes('qualificationSpecPinned:false'));
});
