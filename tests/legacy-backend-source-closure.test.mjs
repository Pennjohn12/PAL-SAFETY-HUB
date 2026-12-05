// Source reads/in-memory syntax ONLY; never execute the legacy entry or SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildLegacyBackendSource,LEGACY_SOURCE_PINS,inspectLegacyRequires} from '../tools/package8-legacy-backend-source.mjs';
import {sha} from '../tools/package8-legacy-incident-candidate.mjs';

test('legacy default candidate closes every local require with unchanged package/lock and no duplicated ordinary endpoints',()=>{
  const {files,manifest}=buildLegacyBackendSource();
  assert.equal(Object.keys(files).length,10);assert.equal(manifest.files.length,10);
  // Retain the historical source receipt unchanged. The sole reviewed source
  // successor is expiry hardening; this comparison confers no runtime credit.
  const historical=JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_LEGACY_BACKEND_SOURCE_MANIFEST.json','utf8'));
  const old=historical.files.find(row=>row.path==='public-capability-policy.js');
  assert.equal(old.sha256,'4dac6bee8906fa6091d1a731a31806a2429358893bacda44470d9ab153e5e33a');
  assert.equal(old.bytes,5392);
  const current={...old,bytes:5856,sha256:'8e880e27a170d9468664312da68e6de37a35e31996b7c3d5ec1ade517ee7035a',
    sourceSha256:'8e880e27a170d9468664312da68e6de37a35e31996b7c3d5ec1ade517ee7035a'};
  assert.deepEqual(manifest,{...historical,files:historical.files.map(row=>row===old?current:row)});
  for(const row of manifest.files){assert.equal(Buffer.byteLength(files[row.path]),row.bytes);assert.equal(sha(files[row.path]),row.sha256);
    if(row.path.endsWith('.js'))new vm.Script(files[row.path]);}
  for(const name of ['package.json','pnpm-lock.yaml'])assert.equal(files[name],fs.readFileSync('functions/'+name,'utf8'));
  assert.doesNotMatch(files['index.js'],/listOrdinaryFieldHistoryV1|getOrdinaryFieldRecordV1/);
  assert.match(manifest.state,/DO_NOT_EXECUTE/);assert.match(files['index.js'],/admin.initializeApp/);
  assert.deepEqual(manifest.externalRequires,['crypto','firebase-admin','firebase-admin/auth','firebase-admin/firestore','firebase-admin/storage',
    'firebase-functions/params','firebase-functions/v2/https','firebase-functions/v2/scheduler','node:crypto','qrcode','resend','twilio']);
});

test('source closure refuses missing/altered entry, module, package, lock or builder bytes before any SDK can resolve',()=>{
  for(const name of ['functions/index.js','functions/firebase-admin-compat.js','functions/package.json','functions/pnpm-lock.yaml','tools/package8-legacy-incident-candidate.mjs']){
    for(const missing of [false,true])assert.throws(()=>buildLegacyBackendSource(file=>{
      if(file===name){if(missing)throw Error('PRIVATE');return Buffer.from('PRIVATE altered source');}return fs.readFileSync(file);
    }),/^Error: LEGACY_SOURCE_CLOSURE_DENIED$/);
  }
  for(const [name,pin] of Object.entries(LEGACY_SOURCE_PINS))assert.equal(sha(fs.readFileSync(name)),pin);
});

test('require inventory denies computed, resolve and dynamic import rather than guessing an external package',()=>{
  assert.deepEqual(inspectLegacyRequires("const a=require('./known');const b=require('node:crypto');"),['./known','node:crypto']);
  for(const text of ["require(name)","require('./'+name)","require.resolve('firebase-admin')","import('firebase-admin')"])
    assert.throws(()=>inspectLegacyRequires(text),/^Error: LEGACY_SOURCE_CLOSURE_DENIED$/);
});
