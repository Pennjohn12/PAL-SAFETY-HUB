// Built-in source contract checks only. No native host invocation or SDK import.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {loopbackOptions,C,firestoreArguments,requireCurrentRecoveryPlan} from '../tools/package8-current-recovery-r01-scope.mjs';
import {main} from '../tools/package8-current-recovery-r01-host.mjs';
test('host import is inert and only the exact local Firestore endpoint is admitted',()=>{
  assert.equal(typeof main,'function');
  assert.deepEqual(loopbackOptions([{host:'localhost',port:8095}]),[{host:'127.0.0.1',port:8095},undefined]);
  assert.deepEqual(loopbackOptions([[{host:'127.0.0.1',port:'8095'},null]]),[{host:'127.0.0.1',port:8095},null]);
  for(const options of [{host:'example.com',port:8095},{host:'127.0.0.1',port:8096},{host:'127.0.0.1',port:8095,fd:5},
    {host:'127.0.0.1',port:8095,path:'pipe'},{host:'127.0.0.1',port:8095,lookup:()=>{}},
    {get host(){throw Error('getter ran');},port:8095}])assert.throws(()=>loopbackOptions([options]),/SCOPE_DENIED/);
});
test('native host source preserves approval, bounded execution, evidence, and deferred source gates',()=>{
  const text=fs.readFileSync(new URL('../tools/package8-current-recovery-r01-host.mjs',import.meta.url),'utf8');
  for(const marker of ['JR_ONE_RUN','PLAN_HASH','GO ${planHash}','RESOURCE_PIN','UNPINNED_IMPORT','ESM_PIN',
    'RESOURCE_STREAM_DENIED','TLS_DENIED','UDP_DENIED','PROCESS_DENIED','WORKER_DENIED','FETCH_DENIED','MATRIX_TIMEOUT',
    'RECHECK ${planHash}','process.exit(1)','NO_CLEANUP'])assert.ok(text.includes(marker),marker);
  assert.equal(/\b(?:rmSync|unlinkSync|rmdirSync)\s*\(/.test(text),false);
  assert.ok(text.includes('final-owned-records.json'));assert.ok(text.includes('ephemeralDatabaseEndsOnShutdown:true'));
  assert.equal(text.includes('recordsRetained:28'),false);
  assert.ok(text.indexOf("const sdk=createRequire")>text.indexOf('syncBuiltinESMExports();'));
});
test('fresh demo backend is bounded, deny-all and cannot accept an empty/unapproved plan',()=>{
  assert.equal(C.supervisorMs,240000);assert.equal(C.hostMs,210000);assert.equal(C.matrixMs,150000);
  assert.throws(()=>requireCurrentRecoveryPlan({}),/SCOPE_DENIED/);
  const args=firestoreArguments({firestoreJar:C.firestoreJar});
  assert.equal(args[args.indexOf('--project_id')+1],C.project);
  assert.equal(args.at(-1),C.root+'/candidate/firestore.p8.rules');
  assert.equal(args.includes('8099'),false);
});
test('prepared plan owns exactly28 paths and closes source, SDK and JDK provenance without native credit',()=>{
  const plan=JSON.parse(fs.readFileSync(new URL('../tools/package8-current-recovery-r01-plan.json',import.meta.url)));
  requireCurrentRecoveryPlan(plan);
  assert.equal(plan.executionContext.executor,'JR');assert.equal(plan.executionStatus,'NOT_RUN');assert.equal(plan.nativeQualified,false);
  assert.equal(plan.provenance.retainedSourceFiles,3112);assert.equal(plan.provenance.jdkFiles,486);
  assert.equal(new Set(plan.ownedPaths).size,28);assert.equal(plan.cases.length,8);
  assert.equal(plan.cleanup,'NONE_RETAIN_ALL_EVIDENCE');assert.equal(plan.limits.automaticRetry,0);
  assert.equal(plan.databasePersistence,false);assert.equal(plan.finalSnapshot.records,28);assert.equal(plan.finalSnapshot.maximumBytes,263168);
  assert.equal(plan.consoleHelper.maxProcesses,2);assert.equal(plan.internalFirestoreListener.nodeClientAccess,false);
  const script=fs.readFileSync(new URL('../tools/package8-current-recovery-r01-run.ps1',import.meta.url),'utf8');
  assert.ok(script.includes('JR_ONE_RUN'));assert.equal(script.includes('CONTROL_ROOM_ONE_RUN'),false);
});
