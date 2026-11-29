import test from 'node:test';
import assert from 'node:assert/strict';
import {buildCurrentDeliverySourceR07,BASE_PATH,CHANGES} from '../tools/package8-current-delivery-source-r07.mjs';
import {readConnectedSourceInput} from '../tools/package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';

test('R07 contains all five service repairs and preserves other outputs, browser, host and routes',()=>{
  const b=buildCurrentDeliverySourceR07(),base=JSON.parse(readConnectedSourceInput(BASE_PATH));
  assert.equal(Object.keys(b.files).length,82);assert.equal(b.provenance.inputs.length,113);
  for(const row of base.manifest.files){
    const c=CHANGES.find(c=>c.target===row.path);
    if(!c){assert.equal(b.files[row.path],base.files[row.path]);assert.deepEqual(b.manifest.files.find(r=>r.path===row.path),row);}
    else{
      let body=readConnectedSourceInput(c.source).toString();
      for(const name of c.rewrites)body=body.replace("require('../functions-employee-link/"+name+"')","require('../"+name+"')");
      assert.equal(b.files[c.target],body);assert.equal(b.manifest.files.find(r=>r.path===c.target).source,c.source);
    }
  }
  for(const key of ['browserFiles','browserManifest','hostBlock','hostManifest'])assert.deepEqual(b[key],base[key]);
  for(const key of ['callableNames','deliveryCallableNames'])assert.deepEqual(b.manifest[key],base.manifest[key]);
  assert.equal(validateCurrentSourceClosure(b.files),true);
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest})));
  for(const [key,value]of Object.entries(b.acceptance))assert.equal(value,key==='sourcePrepared');
});

test('R07 rejects partial service delivery, base/browser drift and a changed publication snapshot',()=>{
  for(const target of [BASE_PATH,...CHANGES.map(c=>c.source),'assets/js/daily-safety-signoff-page.js'])
    assert.throws(()=>buildCurrentDeliverySourceR07(name=>{const raw=readConnectedSourceInput(name);return name===target?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R07_DENIED/);
  let reads=0;assert.throws(()=>buildCurrentDeliverySourceR07(name=>{const raw=readConnectedSourceInput(name);return name===CHANGES[4].source&&++reads===2?Buffer.concat([raw,Buffer.from('\n')]):raw;}),/R07_DENIED/);
});
