import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {catalogFixtureLinkProvenance,catalogFixtureTimestamp as stamp,classifyCatalogPrimaryFailure as classify} from './security-emulator/history-catalog-fixture-contract.mjs';
test('actual fixture timestamp helper chooses exact microsecond-aligned values and rejects rounding or malformed inputs',()=>{
  class Timestamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}}
  for(const [s,n] of [[100,123456000],[1000,123000],[0,0],[253402300799,999999000]]){
    const t=stamp(Timestamp,s,n);assert.ok(t instanceof Timestamp);assert.deepEqual([t.seconds,t.nanoseconds],[s,n]);
    assert.equal(t.nanoseconds,Math.floor(t.nanoseconds/1000)*1000);
  }
  for(const [s,n] of [[100,123456789],[1000,123],[100,1000000000],[-1,0],[1.5,0],[0,-1],[0,0.5],[0,'sensitive'],[Infinity,0]])
    assert.throws(()=>stamp(Timestamp,s,n),/^Error: CATALOG_FIXTURE_TIMESTAMP_DENIED$/);
  assert.throws(()=>stamp(null,100,0),/CATALOG_FIXTURE_TIMESTAMP_DENIED/);
  const source=fs.readFileSync(new URL('./security-emulator/package8-history-catalog.emulator.test.mjs',import.meta.url),'utf8');
  assert.match(source,/catalogFixtureTimestamp\(Timestamp,100,123456000\)/);assert.match(source,/catalogFixtureTimestamp\(Timestamp,now,123000\)/);
  assert.doesNotMatch(source,/new Timestamp\(/);assert.match(source,/assert\.deepEqual\(rows\[i\]\.data\(\),expected\.get\(manifest\[i\]\)\)/);
});
test('every runtime fixture principal passes actual no-self two-person identity projection before app initialization',()=>{
  const require=createRequire(import.meta.url),{projectUnlockedLinkedIdentity:project}=require('../functions/linked-identity-pair-projection');
  for(const uid of ['p8-catalog-author','p8-catalog-peer','p8-catalog-admin']){
    const employeeId=uid+'-employee',link={authUid:uid,authEmailCanonical:uid+'@example.invalid',employeeId,intakeId:'',state:'active',version:3,
      authSnapshotHash:'1'.repeat(64),employeeSnapshotHash:'2'.repeat(64),...catalogFixtureLinkProvenance,lockVersion:3};
    const claim=()=>Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]]));
    assert.equal(project({actorUid:uid,linkDocumentId:uid,claimDocumentId:employeeId,link,claim:claim()}).allowed,true);
    link.approvingUid=uid;
    assert.equal(project({actorUid:uid,linkDocumentId:uid,claimDocumentId:employeeId,link,claim:claim()}).allowed,false,'coherent self-approval must still deny');
  }
  const source=fs.readFileSync(new URL('./security-emulator/package8-history-catalog.emulator.test.mjs',import.meta.url),'utf8');
  assert.match(source,/\.\.\.catalogFixtureLinkProvenance,lockVersion:3/);assert.doesNotMatch(source,/approvingUid:admin/);
  assert.ok(source.indexOf('assert.equal(projectUnlockedLinkedIdentity(')<source.indexOf('const app=initializeApp('));
});
test('primary failure classification never reads error getters/coercion or emits sensitive text and is recorded before cleanup',()=>{
  for(const [code,label] of [['unauthenticated','UNAUTHENTICATED'],['failed-precondition','FAILED_PRECONDITION'],
    ['permission-denied','PERMISSION_DENIED'],['ERR_ASSERTION','ASSERTION'],['private email/token/path','OTHER'],[3,'OTHER']])
    assert.equal(classify(Object.assign(Error('private incident'),{code})),label);
  let touched=false;const getter={};Object.defineProperty(getter,'code',{get(){touched=true;throw Error('sensitive');}});
  assert.equal(classify(getter),'OTHER');assert.equal(touched,false);
  assert.equal(classify(new Proxy({}, {getOwnPropertyDescriptor(){throw Error('sensitive');}})),'OTHER');
  for(const e of [null,undefined,'private error',{code:{toString(){throw Error('private');}}}])assert.equal(classify(e),'OTHER');
  const source=fs.readFileSync(new URL('./security-emulator/package8-history-catalog.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(source.indexOf("console.log('P8_CATALOG_PRIMARY_FAILURE='+classifyCatalogPrimaryFailure(error))")<source.indexOf('const rows=await db.getAll'));
  assert.match(source,/throw error;\s*\}finally/);
});
