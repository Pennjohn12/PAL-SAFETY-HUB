import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {inspectLocalUploadStorageCompatibility,requireCompatibleLocalUploadStorage} from '../tools/package6-upload-local-storage-compatibility.mjs';
const ROOT='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/';
test('actual cached source is identified but cannot qualify version-safe upload or cleanup',()=>{
  const result=inspectLocalUploadStorageCompatibility();assert.equal(result.observedSourceVersion,'14.11.0');
  for(const key of ['usableForStrictUploadFixture','executionReady','toolAdopted','emulatorStarted','sourceEvaluated','nativeQualified'])assert.equal(result[key],false);
  assert.equal(result.sourcePins.length,4);assert.equal(result.incompatibleRequirements.length,6);
  for(const key of ['getObject','updateObjectMetadata','deleteObject','copyObject']){assert.equal(result.calls[key].versionFieldsForwarded,false);assert.ok(result.calls[key].line>0);}
  assert.equal(Object.isFrozen(result),true);assert.equal(Object.isFrozen(result.calls.deleteObject),true);
  assert.throws(()=>requireCompatibleLocalUploadStorage(),/^Error: P6_LOCAL_STORAGE_VERSION_PRECONDITIONS_UNSUPPORTED$/);
});
test('each unknown or changed cached source is denied rather than silently adopted',()=>{
  const observed=inspectLocalUploadStorageCompatibility();
  for(const row of observed.sourcePins){let reads=0;assert.throws(()=>inspectLocalUploadStorageCompatibility(name=>{
    reads++;return name===row.path?Buffer.from('changed PRIVATE source'):fs.readFileSync(ROOT+name);
  }),error=>error.message==='P6_LOCAL_STORAGE_SOURCE_UNQUALIFIED');assert.ok(reads>=1&&reads<=4);}
});
test('missing malformed oversized or throwing source ports never expose raw errors or admit a backend',()=>{
  for(const read of [()=>null,()=>'',()=>Buffer.alloc(32769),()=>{throw Error('PRIVATE path');}]){
    assert.throws(()=>inspectLocalUploadStorageCompatibility(read),error=>error.message==='P6_LOCAL_STORAGE_SOURCE_UNQUALIFIED');
    assert.throws(()=>requireCompatibleLocalUploadStorage(read),error=>error.message==='P6_LOCAL_STORAGE_SOURCE_UNQUALIFIED');
  }
});
