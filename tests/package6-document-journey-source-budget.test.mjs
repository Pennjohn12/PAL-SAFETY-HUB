import test from 'node:test';import assert from 'node:assert/strict';
import {measureDocumentJourneySourceBudget,JOURNEY_SOURCE_BUDGET} from '../tools/package6-document-journey-source-budget.mjs';
function run(samples,remainingMs=180000){let stamp=0n,index=0;const result=measureDocumentJourneySourceBudget({remainingMs,nowNs:()=>stamp,
  assertCurrent:()=>{stamp+=BigInt(samples[index++]);return true;}});return {result,index};}
test('three fresh full checks use the slowest sample and reserve closure time',()=>{
  const {result,index}=run([10000000,20000000,30000000]);assert.equal(index,3);
  assert.equal(result.projectedVerificationMs,42540);assert.equal(result.measurementMs,60);assert.equal(result.availableAfterReserveMs,149940);
  assert.equal(result.canAttemptJourney,true);assert.equal(result.nativeUpperBoundProven,false);assert.equal(result.nativeQualified,false);assert.equal(result.executionReady,false);
  assert.ok(Object.isFrozen(result));assert.equal(JOURNEY_SOURCE_BUDGET.modeledScopeCalls,1418);
});
test('slow checks or insufficient remaining time refuse before the caller may start writes',()=>{
  assert.equal(run([200000000,200000000,200000000]).result.canAttemptJourney,false);
  assert.equal(run([1,1,1],30000).result.canAttemptJourney,false);
});
test('a failed verifier or a reversed clock cannot produce a passing estimate',()=>{
  let calls=0;assert.throws(()=>measureDocumentJourneySourceBudget({remainingMs:180000,nowNs:()=>0n,assertCurrent:()=>{calls++;return false;}}));assert.equal(calls,1);
  let n=0;assert.throws(()=>measureDocumentJourneySourceBudget({remainingMs:180000,nowNs:()=>n++===0?2n:1n,assertCurrent:()=>true}));
  const failure=Error('synthetic verification failure');assert.throws(()=>measureDocumentJourneySourceBudget({remainingMs:180000,nowNs:()=>0n,assertCurrent:()=>{throw failure;}}),e=>e===failure);
});
