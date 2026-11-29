import test from 'node:test';
import assert from 'node:assert/strict';
import {buildCurrentDeliverySourceR06,BASE_PATH,CHANGES} from '../tools/package8-current-delivery-source-r06.mjs';
import {readConnectedSourceInput} from '../tools/package8-current-delivery-source-r03.mjs';
import {sha} from '../tools/package8-current-source-r01.mjs';

test('R06 includes both final JR fixes while preserving every server output, route and host byte',()=>{
  const b=buildCurrentDeliverySourceR06(),base=JSON.parse(readConnectedSourceInput(BASE_PATH));
  for(const key of ['files','manifest','hostBlock','hostManifest'])assert.deepEqual(b[key],base[key]);
  assert.equal(b.browserManifest.length,8);assert.equal(b.provenance.inputs.length,111);
  for(const row of b.browserManifest){
    const change=CHANGES.find(c=>c.path===row.path);
    assert.equal(b.browserFiles[row.path],change?readConnectedSourceInput(row.path).toString():base.browserFiles[row.path]);
    assert.equal(sha(b.browserFiles[row.path]),row.sha256);
  }
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest})));
  for(const [key,value]of Object.entries(b.acceptance))assert.equal(value,key==='sourcePrepared');
});

test('R06 rejects base drift, either incomplete JR delivery, unrelated host drift and changes during publication',()=>{
  for(const target of [BASE_PATH,...CHANGES.map(c=>c.path),'projects.html'])
    assert.throws(()=>buildCurrentDeliverySourceR06(name=>{const raw=readConnectedSourceInput(name);return name===target?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R06_DENIED/);
  let reads=0;assert.throws(()=>buildCurrentDeliverySourceR06(name=>{const raw=readConnectedSourceInput(name);return name===CHANGES[1].path&&++reads===2?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R06_DENIED/);
});
