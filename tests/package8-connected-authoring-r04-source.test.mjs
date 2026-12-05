// Pure injected orchestration. No SDK/emulator/browser/process/network runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {loadConnectedAuthoringSource,CONNECTED_AUTHORING_SOURCE_VERSION} from './security-emulator/connected-authoring-r04-source-loader.mjs';
import {connectedAuthoringFixture,CONNECTED_AUTHORING_CASES,runConnectedAuthoringMatrix} from './security-emulator/connected-authoring-r04-matrix.mjs';
const bytes=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json',import.meta.url));
class Timestamp{constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}
function memoryDb(){const f=fixture();f.docs.clear();let queryCalls=0;const touched=[];
  const convert=row=>{const r=structuredClone(row);if(r&&Object.hasOwn(r,'createdAt'))r.createdAt=new Timestamp(r.createdAt.seconds+900,r.createdAt.nanoseconds);return r;};
  const snapshot=p=>({ref:{path:p},exists:f.docs.has(p),data:()=>convert(f.docs.get(p))});
  const db={doc:p=>{touched.push(p);return {path:p};},collection:()=>{queryCalls++;throw Error('no queries');},getAll:async(...refs)=>refs.map(r=>snapshot(r.path)),
    batch:()=>{const staged=[];return {create:(r,v)=>staged.push([r.path,structuredClone(v)]),commit:async()=>{assert.ok(staged.every(([p])=>!f.docs.has(p)));for(const [p,v]of staged)f.docs.set(p,v);}};},
    runTransaction:(fn,o)=>f.options.db.runTransaction(tx=>fn({get:async ref=>{touched.push(ref.path);const r=await tx.get(ref);return {...r,ref,data:()=>convert(r.data())};},create:tx.create}),o)};
  return {db,docs:f.docs,touched,queryCalls:()=>queryCalls};}

test('current R07 source runs the existing bounded authoring/recovery driver with fourteen inactive routes',async()=>{
  const source=loadConnectedAuthoringSource(bytes),f=memoryDb(),result=await runConnectedAuthoringMatrix({assertActive:()=>{},source,db:f.db,Timestamp,FieldValue,owner:'revision-'+'6'.repeat(32),nowSeconds:()=>1000});
  assert.equal(source.sourceVersion,CONNECTED_AUTHORING_SOURCE_VERSION);
  assert.deepEqual(result.cases,CONNECTED_AUTHORING_CASES);assert.equal(result.caseResults.length,6);
  assert.equal(result.records,14);assert.equal(f.docs.size,14);assert.equal(result.counts.callerOperations,12);
  assert.equal(result.counts.seedCreates,11);assert.equal(result.counts.serviceCreates,3);assert.equal(result.counts.lostAcknowledgements,1);
  assert.equal(result.counts.scopeGuardDenials,3);assert.equal(f.queryCalls(),0);
  assert.ok(f.touched.every(p=>result.ownedPaths.includes(p)));assert.equal(result.evidenceSnapshot.length,14);
  assert.equal(result.databaseRulesCredit,false);assert.equal(result.qualification,'CALLER_MUST_DISTINGUISH_INJECTED_FROM_NATIVE');
  assert.equal(result.realAuth,false);assert.equal(result.realBrowser,false);
});

test('R04 rejects withdrawn R05 and R06 source and any changed current source before construction',()=>{
  for(const version of ['R05','R06']){
    const old=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_'+version+'.json',import.meta.url));
    assert.throws(()=>loadConnectedAuthoringSource(old),/SOURCE_DENIED/);
  }
  const changed=Buffer.from(bytes);changed[changed.length-2]^=1;
  assert.throws(()=>loadConnectedAuthoringSource(changed),/SOURCE_DENIED/);
});
