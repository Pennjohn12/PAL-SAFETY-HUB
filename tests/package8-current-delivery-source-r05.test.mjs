import test from 'node:test';
import assert from 'node:assert/strict';
import {buildCurrentDeliverySourceR05,BASE_PATH,SOURCE,TARGET} from '../tools/package8-current-delivery-source-r05.mjs';
import {readConnectedSourceInput} from '../tools/package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';

test('R05 changes only the corrected session while retaining the completed-view page and all route sets',()=>{
  const b=buildCurrentDeliverySourceR05(),base=JSON.parse(readConnectedSourceInput(BASE_PATH));
  assert.equal(Object.keys(b.files).length,82);assert.equal(b.manifest.files.length,82);
  for(const row of base.manifest.files)if(row.path!==TARGET){assert.equal(b.files[row.path],base.files[row.path]);assert.deepEqual(b.manifest.files.find(r=>r.path===row.path),row);}
  for(const name of ['browserFiles','browserManifest','hostBlock','hostManifest'])assert.deepEqual(b[name],base[name]);
  assert.deepEqual(b.manifest.callableNames,base.manifest.callableNames);assert.deepEqual(b.manifest.deliveryCallableNames,base.manifest.deliveryCallableNames);
  assert.equal(validateCurrentSourceClosure(b.files),true);
  let expected=readConnectedSourceInput(SOURCE).toString();
  for(const name of ['activation-mode','callable-error'])expected=expected.replace("require('../functions-employee-link/"+name+"')","require('../"+name+"')");
  assert.equal(b.files[TARGET],expected);
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest})));
  for(const [name,value]of Object.entries(b.acceptance))assert.equal(value,name==='sourcePrepared');
});

test('R05 rejects changed archive, changed correction, browser drift and publication-time source changes',()=>{
  for(const target of [BASE_PATH,SOURCE,'assets/js/daily-safety-signoff-page.js','projects.html'])
    assert.throws(()=>buildCurrentDeliverySourceR05(name=>{const raw=readConnectedSourceInput(name);return name===target?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R05_DENIED/);
  let count=0;assert.throws(()=>buildCurrentDeliverySourceR05(name=>{const raw=readConnectedSourceInput(name);return name===SOURCE&&++count===2?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R05_DENIED/);
});
