// Pure injected orchestration. No SDK/emulator/browser/process/network runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {loadConnectedAuthoringSource,CONNECTED_AUTHORING_SOURCE_VERSION} from './security-emulator/connected-authoring-r01-source-loader.mjs';
import {connectedAuthoringFixture,CONNECTED_AUTHORING_CASES,runConnectedAuthoringMatrix} from './security-emulator/connected-authoring-r01-matrix.mjs';
const bytes=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R03.json',import.meta.url));
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
class Timestamp{constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}
function memoryDb(){const f=fixture();f.docs.clear();let queryCalls=0;const touched=[];
  const convert=row=>{const r=structuredClone(row);if(r&&Object.hasOwn(r,'createdAt'))r.createdAt=new Timestamp(r.createdAt.seconds+900,r.createdAt.nanoseconds);return r;};
  const snapshot=p=>({ref:{path:p},exists:f.docs.has(p),data:()=>convert(f.docs.get(p))});
  const db={doc:p=>{touched.push(p);return {path:p};},collection:()=>{queryCalls++;throw Error('no queries');},getAll:async(...refs)=>refs.map(r=>snapshot(r.path)),
    batch:()=>{const staged=[];return {create:(r,v)=>staged.push([r.path,structuredClone(v)]),commit:async()=>{assert.ok(staged.every(([p])=>!f.docs.has(p)));for(const [p,v]of staged)f.docs.set(p,v);}};},
    runTransaction:(fn,o)=>f.options.db.runTransaction(tx=>fn({get:async ref=>{touched.push(ref.path);const r=await tx.get(ref);return {...r,ref,data:()=>convert(r.data())};},create:tx.create}),o)};
  return {db,docs:f.docs,touched,queryCalls:()=>queryCalls};}
test('fixed current79 loader and narrow fixture do not reuse old28-row completion work',()=>{
  const source=loadConnectedAuthoringSource(bytes),f=connectedAuthoringFixture('revision-'+'6'.repeat(32),source);
  assert.equal(source.sourceVersion,CONNECTED_AUTHORING_SOURCE_VERSION);assert.equal(f.seed.size,11);assert.equal(f.manifest.length,14);assert.equal(f.groups.length,1);
  const changed=Buffer.from(bytes);changed[changed.length-2]^=1;assert.throws(()=>loadConnectedAuthoringSource(changed),/SOURCE_DENIED/);
  const old=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json',import.meta.url));assert.throws(()=>loadConnectedAuthoringSource(old),/SOURCE_DENIED/);
});
test('six connected cases use12 bounded calls, one3-row creation and fresh own recovery with exact scope-denial labels',async()=>{
  const source=loadConnectedAuthoringSource(bytes),f=memoryDb(),result=await runConnectedAuthoringMatrix({assertActive:()=>{},source,db:f.db,Timestamp,FieldValue,owner:'revision-'+'6'.repeat(32),nowSeconds:()=>1000});
  assert.deepEqual(result.cases,CONNECTED_AUTHORING_CASES);assert.equal(result.caseResults.length,6);assert.equal(result.records,14);assert.equal(f.docs.size,14);
  assert.equal(result.counts.callerOperations,12);assert.equal(result.counts.seedCreates,11);assert.equal(result.counts.serviceCreates,3);assert.equal(result.counts.lostAcknowledgements,1);
  assert.equal(result.counts.scopeGuardDenials,3);assert.equal(f.queryCalls(),0);assert.ok(f.touched.every(p=>result.ownedPaths.includes(p)));
  assert.equal(result.evidenceSnapshot.length,14);assert.ok(result.snapshotBytes<=130048);assert.equal(result.databaseRulesCredit,false);
  assert.equal(result.qualification,'CALLER_MUST_DISTINGUISH_INJECTED_FROM_NATIVE');assert.equal(result.realAuth,false);assert.equal(result.realBrowser,false);
});
test('existing owned data is rejected before any fixture write and excessive native attempts cannot pass',async()=>{
  const source=loadConnectedAuthoringSource(bytes),owner='revision-'+'7'.repeat(32),f=memoryDb(),manifest=connectedAuthoringFixture(owner,source).manifest;
  f.docs.set(manifest[0],{preserve:true});await assert.rejects(runConnectedAuthoringMatrix({assertActive:()=>{},source,db:f.db,Timestamp,FieldValue,owner,nowSeconds:()=>1000}));
  assert.deepEqual([...f.docs],[[manifest[0],{preserve:true}]]);
  const g=memoryDb(),normal=g.db.runTransaction;g.db.runTransaction=async(fn,o)=>{let value;for(let i=0;i<4;i++)value=await normal(fn,o);return value;};
  await assert.rejects(runConnectedAuthoringMatrix({assertActive:()=>{},source,db:g.db,Timestamp,FieldValue,owner,nowSeconds:()=>1000}));assert.equal(g.docs.size,11);
});

test('required lease closes across deferred seed and transaction reads without subsequent backend work',async()=>{
  const source=loadConnectedAuthoringSource(bytes),owner='revision-'+'8'.repeat(32);
  await assert.rejects(runConnectedAuthoringMatrix({source,db:memoryDb().db,Timestamp,FieldValue,owner}),/function/);
  for(const stage of ['seed','transaction']){
    const f=memoryDb(),entered=deferred(),release=deferred();let active=true,calls=0,paused=false;
    const assertActive=()=>{if(!active)throw Error('LEASE_CLOSED');};
    if(stage==='seed'){
      const getAll=f.db.getAll;f.db.getAll=async(...refs)=>{calls++;const result=await getAll(...refs);entered.resolve();await release.promise;return result;};
    }else{
      const run=f.db.runTransaction;f.db.runTransaction=(fn,o)=>{calls++;return run(tx=>fn({...tx,get:async ref=>{
        calls++;const result=await tx.get(ref);if(!paused){paused=true;entered.resolve();await release.promise;}return result;
      },create:(...args)=>{calls++;return tx.create(...args);}}),o);};
    }
    const pending=runConnectedAuthoringMatrix({source,db:f.db,Timestamp,FieldValue,owner,assertActive,nowSeconds:()=>1000});
    await entered.promise;active=false;const before=calls,touched=f.touched.length;release.resolve();
    await assert.rejects(pending,/LEASE_CLOSED/);assert.equal(calls,before);assert.equal(f.touched.length,touched);
    assert.equal(f.docs.size,stage==='seed'?0:11);
  }
});

test('lease closure rejects delayed first callback and retry before backend dispatch',async()=>{
  const source=loadConnectedAuthoringSource(bytes),owner='revision-'+'9'.repeat(32);
  for(const retry of [false,true]){
    const f=memoryDb(),entered=deferred(),release=deferred();let active=true,gets=0,creates=0;
    const run=f.db.runTransaction;f.db.runTransaction=(fn,o)=>run(async tx=>{
      const watched={get:(...args)=>{gets++;return tx.get(...args);},create:(...args)=>{creates++;return tx.create(...args);}};
      if(retry)await fn(watched);
      entered.resolve();await release.promise;return fn(watched);
    },o);
    const pending=runConnectedAuthoringMatrix({source,db:f.db,Timestamp,FieldValue,owner,nowSeconds:()=>1000,
      assertActive:()=>{if(!active)throw Error('LEASE_CLOSED');}});
    await entered.promise;active=false;const before=gets,touched=f.touched.length;release.resolve();
    await assert.rejects(pending,/LEASE_CLOSED/);assert.equal(gets,before);assert.equal(creates,0);assert.equal(f.touched.length,touched);assert.equal(f.docs.size,11);
  }
});

test('an in-flight seed or service commit may settle but cannot admit the next step after lease closure',async()=>{
  const source=loadConnectedAuthoringSource(bytes),owner='revision-'+'a'.repeat(32);
  for(const stage of ['seed','service']){
    const f=memoryDb(),entered=deferred(),release=deferred();let active=true,transactions=0;
    const normal=f.db.runTransaction;
    f.db.runTransaction=async(fn,o)=>{transactions++;const result=await normal(fn,o);
      if(stage==='service'&&f.docs.size===14){entered.resolve();await release.promise;}return result;};
    if(stage==='seed'){const make=f.db.batch;f.db.batch=()=>{const batch=make();return {...batch,commit:async()=>{
      const result=await batch.commit();entered.resolve();await release.promise;return result;
    }};};}
    const pending=runConnectedAuthoringMatrix({source,db:f.db,Timestamp,FieldValue,owner,nowSeconds:()=>1000,
      assertActive:()=>{if(!active)throw Error('LEASE_CLOSED');}});
    await entered.promise;active=false;const before=transactions,touched=f.touched.length;release.resolve();
    await assert.rejects(pending,/LEASE_CLOSED/);assert.equal(transactions,before);assert.equal(f.touched.length,touched);
    assert.equal(f.docs.size,stage==='seed'?11:14); // Settlement preserved, not falsely undone.
  }
});
