import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildCurrentSourceR01,readCurrentSourceInput,validateCurrentSourceClosure,sha,
  HISTORICAL_MANIFEST,DELTA,TEMPLATE_PINS} from '../tools/package8-current-source-r01.mjs';

test('current69 source has exactly one reviewed delta and never reads historical receipts',()=>{
  const reads=[];
  const result=buildCurrentSourceR01(name=>{reads.push(name);return readCurrentSourceInput(name);});
  const old=JSON.parse(readCurrentSourceInput(HISTORICAL_MANIFEST));
  assert.equal(sha(JSON.stringify(result.manifest)),result.sourceVersion);
  assert.equal(result.sourceVersion,'142d359d7e5f4f5df3e46c7a4d7bf9d11be8e7a36a76384367f0e603133c202c');
  assert.equal(result.provenance.unchangedOutputs,68);assert.equal(result.provenance.changedOutputs,1);
  assert.equal(reads.length,70);assert.equal(new Set(reads).size,70);
  assert.ok(reads.every(n=>!n.includes('stdout')&&!n.includes('Temp')&&!n.includes('node_modules')));
  assert.deepEqual(result.manifest.callableNames,old.callableNames);
  assert.equal(result.manifest.callableNames.length,17);
  const changed=[];
  for(const row of result.manifest.files){
    assert.equal(sha(result.files[row.path]),row.sha256);
    assert.equal(Buffer.byteLength(result.files[row.path]),row.bytes);
    const before=old.files.find(r=>r.path===row.path);
    if(before.sha256!==row.sha256)changed.push(row.path);
    else assert.deepEqual(row,before);
  }
  assert.deepEqual(changed,[DELTA.path]);
  assert.match(result.files['.env.pal-safety-hub-staging'],/PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled/);
  assert.deepEqual(result.acceptance,{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,
    cloudExecuted:false,executionApproved:false,activationEnabled:false,releaseReady:false,packageComplete:false});
  assert.equal(result.provenance.historicalEvidenceReconstructed,false);
  assert.equal(validateCurrentSourceClosure(result.files),true);
});

test('current source refuses stale catalog, unrelated source drift and template drift',()=>{
  for(const target of [DELTA.source,'functions/daily-safety-revision-completion-service.js',
    'tools/package8-linked-field-candidate-source.py',HISTORICAL_MANIFEST]){
    assert.throws(()=>buildCurrentSourceR01(name=>{
      const b=readCurrentSourceInput(name);return name===target?Buffer.concat([b,Buffer.from('\n')]):b;
    }),/P8_CURRENT_SOURCE_R01_DENIED/);
  }
});

test('source inputs reject external paths, traversal, oversized and non-byte readers',()=>{
  for(const name of ['../functions/index.js','C:/Temp/old.stdout','functions/../package.json',
    'tools\\file.mjs','node_modules/firebase-admin/index.js','tools/../../file.mjs']){
    assert.throws(()=>readCurrentSourceInput(name),/P8_CURRENT_SOURCE_R01_DENIED/);
  }
  assert.throws(()=>buildCurrentSourceR01(()=>Buffer.alloc(1048577)),/P8_CURRENT_SOURCE_R01_DENIED/);
  assert.throws(()=>buildCurrentSourceR01(()=> 'not bytes'),/P8_CURRENT_SOURCE_R01_DENIED/);
});

test('closure rejects missing local dependencies, external additions and dynamic loading',()=>{
  for(const files of [
    {'index.js':"require('./missing')"},
    {'index.js':"require('node:child_process')"},
    {'index.js':"require(x)"},
    {'index.js':"import('firebase-admin')"},
    {'index.js':"require('../outside')"},
    {'../outside.js':'module.exports={}'},
    {'index.js':"require.resolve('firebase-admin')"}
  ])assert.throws(()=>validateCurrentSourceClosure(files),/P8_CURRENT_SOURCE_R01_DENIED/);
});

test('source-only module imports only built-ins and preserves all historical template bytes',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-current-source-r01.mjs',import.meta.url),'utf8');
  const imports=[...source.matchAll(/^import .* from '([^']+)';$/gm)].map(m=>m[1]);
  assert.deepEqual(imports,['node:fs','node:path','node:crypto','node:url']);
  for(const [name,pin]of Object.entries(TEMPLATE_PINS))assert.equal(sha(readCurrentSourceInput(name)),pin);
  assert.ok(!source.includes('child_process'));
});
