// Built-ins and pure owned-fixture helper ONLY. No SDK, data or emulator.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {reconciliationTimestampMutation} from './security-emulator/reconciliation-runtime-fixture.mjs';

const stored=({seconds,nanoseconds})=>({seconds,nanoseconds:Math.floor(nanoseconds/1000)*1000});
test('sub-microsecond injection can collapse; full-microsecond mutation survives modeled storage at both boundaries',()=>{
  const original={seconds:100,nanoseconds:123456000};
  assert.deepEqual(stored({...original,nanoseconds:original.nanoseconds+1}),original);
  for(const nanoseconds of [0,1000,123456000,999998000,999999000]){
    const before=Object.freeze({seconds:253402300799,nanoseconds});
    const changed=reconciliationTimestampMutation(before);
    assert.equal(changed.seconds,before.seconds);assert.equal(Math.abs(changed.nanoseconds-nanoseconds),1000);
    assert.deepEqual(stored(changed),changed);assert.notDeepEqual(stored(changed),before);
    assert.deepEqual(before,{seconds:253402300799,nanoseconds});assert.ok(Object.isFrozen(changed));
  }
});
test('invalid or unaligned timestamp input refuses without inventing an observed cleanup owner',()=>{
  for(const value of [null,{}, {seconds:-1,nanoseconds:0},{seconds:1.5,nanoseconds:0},
    {seconds:253402300800,nanoseconds:0},{seconds:100,nanoseconds:1},{seconds:100,nanoseconds:999999999},
    {seconds:100,nanoseconds:-1000},{seconds:100,nanoseconds:1e9}])assert.throws(()=>reconciliationTimestampMutation(value));
});
test('future runtime requires readback before corruption denial, restores in finally and emits only fixed phase names',()=>{
  const source=fs.readFileSync('tests/security-emulator/package8-reconciliation.emulator.test.mjs','utf8');
  assert.ok(source.indexOf('assert.deepEqual(readTimestamp(stored.createdAt),changedParts)')<source.indexOf("failureStage=kind==='TIMESTAMP'?'TIMESTAMP_DENIAL'"));
  assert.ok(source.includes("else assert.equal(stored.requestFingerprint,'0'.repeat(64))"));
  assert.ok(source.includes('finally{await db.doc(target).set({...planned.get(target),createdAt:original});}'));
  assert.ok(source.includes("catch{mark('FAILURE_STAGE='+failureStage);mark('PRIMARY_FAILURE')"));
  assert.doesNotMatch(source,/nanoseconds\+1|nanoseconds-1|catch\s*\([^)]*\)\s*\{mark/);
  // The consumed executor is deliberately NOT repinned into another approval.
  const runner=fs.readFileSync('tools/package8-reconciliation-run.ps1','utf8');
  assert.ok(runner.includes('pal-p8-reconciliation-runtime-r01'));
  assert.ok(runner.includes('f5e9b7bb8acc9f5e73d0337b9387a0dcdec534cb64798abd87ef58b04ab6bb0f'));
});
