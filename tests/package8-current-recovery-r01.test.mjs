// Actual pinned service source with injected transactions/timestamps only.
// No SDK, emulator, browser, Auth, HTTP, cloud, cleanup or process launch.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {loadCurrentRecoverySource,CURRENT_RECOVERY_SOURCE_VERSION} from './security-emulator/current-recovery-r01-source-loader.mjs';
import {runCurrentRecoveryMatrix} from './security-emulator/current-recovery-r01-matrix.mjs';
const bytes=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json',import.meta.url));
class Timestamp{constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}
function memoryDb({serialize=false}={}){
  const f=fixture();f.docs.clear();
  const data=row=>{const r=structuredClone(row);if(r&&Object.hasOwn(r,'createdAt'))r.createdAt=new Timestamp(r.createdAt.seconds+900,r.createdAt.nanoseconds);return r;};
  const snapshot=p=>({ref:{path:p},exists:f.docs.has(p),data:()=>data(f.docs.get(p))});
  let queue=Promise.resolve();
  const db={doc:p=>({path:p,get:async()=>snapshot(p)}),collection:name=>f.options.db.collection(name),
    getAll:async(...refs)=>refs.map(r=>snapshot(r.path)),batch:()=>{
      const staged=[];return {create:(ref,row)=>{staged.push([ref.path,structuredClone(row)]);},commit:async()=>{
        assert.ok(staged.every(([p])=>!f.docs.has(p)));for(const [p,row]of staged)f.docs.set(p,row);
      }};
    },runTransaction:(callback,settings)=>{
      const run=()=>f.options.db.runTransaction(tx=>callback({get:async ref=>{
        const row=await tx.get(ref);return ref.path?{...row,ref,data:()=>data(row.data())}:row;
      },create:tx.create}),settings);
      if(!serialize)return run();const result=queue.then(run);queue=result.catch(()=>{});return result;
    }};
  return {db,docs:f.docs};
}
test('current source matrix observes injected collision, lost commit acknowledgement and fresh explicit recovery without additional writes',async()=>{
  const source=loadCurrentRecoverySource(bytes),f=memoryDb();
  const result=await runCurrentRecoveryMatrix({source,db:f.db,Timestamp,FieldValue,owner:'revision-'+'d'.repeat(32),nowSeconds:()=>1000});
  assert.equal(result.sourceVersion,CURRENT_RECOVERY_SOURCE_VERSION);assert.equal(result.cases.length,8);assert.equal(f.docs.size,28);
  assert.equal(result.counts.completionWrites,3);assert.equal(result.counts.completionAttempts,3);assert.equal(result.counts.lostAcknowledgements,1);
  assert.equal(result.transactionRetryObserved,true);assert.equal(Object.hasOwn(result,'nativeRetryObserved'),false);
  assert.equal(result.evidenceSnapshot.length,28);assert.deepEqual(result.evidenceSnapshot.map(r=>r.path),result.ownedPaths);
  assert.ok(result.evidenceSnapshot.every(r=>r.data&&typeof r.data==='object'));
  assert.equal(result.retention,'FINAL_28_ROW_SNAPSHOT_ONLY_EPHEMERAL_DATABASE_ENDS_ON_SHUTDOWN_NO_DELETE_CALLS');
  assert.equal(result.qualification,'CALLER_MUST_DISTINGUISH_INJECTED_FROM_NATIVE');
});
test('serial operations cannot be mislabeled as contention and failed overlap retains owned records',async()=>{
  const source=loadCurrentRecoverySource(bytes),f=memoryDb({serialize:true});
  await assert.rejects(runCurrentRecoveryMatrix({source,db:f.db,Timestamp,FieldValue,owner:'revision-'+'e'.repeat(32),overlapMs:5,nowSeconds:()=>1000}));
  assert.equal(f.docs.size,25);assert.equal([...f.docs.keys()].filter(p=>p.startsWith('dailySafetyRevisionCompletions/')).length,0);
});
test('record tampering fails before any source evaluation and old historical identity is not accepted',()=>{
  const altered=Buffer.from(bytes);altered[altered.length-2]^=1;
  assert.throws(()=>loadCurrentRecoverySource(altered),/P8_CURRENT_RECOVERY_SOURCE_DENIED/);
  assert.throws(()=>loadCurrentRecoverySource(Buffer.from('{}')),/P8_CURRENT_RECOVERY_SOURCE_DENIED/);
});
