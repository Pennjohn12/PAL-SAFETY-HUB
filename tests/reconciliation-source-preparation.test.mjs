// Source/syntax only. Never executes a candidate or imports an external SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildReconciliationSource,buildPatchedReconciliationSource,HISTORICAL_SOURCE,RECONCILIATION_SOURCE_PINS} from '../tools/package8-reconciliation-source.mjs';
import {sha} from '../tools/package8-legacy-incident-candidate.mjs';
import {modelSdk} from './helpers/linked-field-sdk-model.mjs';
import {historicalSdkRead} from './helpers/historical-sdk-dependency-inputs.mjs';
import {qualifyOrdinaryHistoryCandidate,qualifyReconciliationCandidate} from '../tools/package8-ordinary-history-sdk-check.mjs';

test('reconciliation source closes fifty-one files and fourteen inactive routes using exact historical dependency bytes',()=>{
  const {files,manifest}=buildReconciliationSource(historicalSdkRead);
  const historical=JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_SOURCE_MANIFEST.json','utf8'));
  const source='functions/linked-field-submission-session.js',previous=historical.files.find(r=>r.source===source),current=manifest.files.find(r=>r.source===source);
  assert.equal(current.sourceSha256,RECONCILIATION_SOURCE_PINS[source]);assert.notEqual(current.sha256,previous.sha256);
  assert.deepEqual({...manifest,files:manifest.files.map(r=>r.source===source?previous:r)},historical);
  assert.equal(manifest.files.length,51);assert.equal(manifest.callableNames.length,14);assert.equal(manifest.canonicalFiles,33);
  assert.ok(manifest.callableNames.includes('reconcileLinkedEmployeeFieldSubmissionV1'));
  const old=JSON.parse(fs.readFileSync(HISTORICAL_SOURCE));
  for(const row of manifest.files){assert.equal(sha(files[row.path]),row.sha256);assert.equal(Buffer.byteLength(files[row.path]),row.bytes);
    if(row.path.endsWith('.js'))new vm.Script(files[row.path]);}
  for(const name of ['package.json','pnpm-lock.yaml','pnpm-workspace.yaml','.env.pal-safety-hub-staging','index.js'])assert.equal(files[name],old.files[name]);
  assert.match(files['.env.pal-safety-hub-staging'],/ACTIVATION_MODE=disabled/);
  const changed=Object.keys(files).filter(name=>files[name]!==old.files[name]);assert.equal(changed.length,5);
  assert.match(manifest.scope,/SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT/);
});


test('complete reconciliation candidate has fourteen disabled model exports and exact caps without body store or key access',async()=>{
  const bundle=buildReconciliationSource(historicalSdkRead),model=modelSdk();
  assert.deepEqual(await qualifyReconciliationCandidate({...bundle,external:model.external}),{exports:14,bodyReads:0});
  assert.deepEqual(model.counts,{store:0,key:0,initialized:1});
  const patchedModel=modelSdk();
  assert.deepEqual(await qualifyReconciliationCandidate({...buildPatchedReconciliationSource(),external:patchedModel.external}),{exports:14,bodyReads:0});
  assert.deepEqual(patchedModel.counts,{store:0,key:0,initialized:1});
  await assert.rejects(qualifyOrdinaryHistoryCandidate({...bundle,external:modelSdk().external}));
  const historical=JSON.parse(fs.readFileSync(HISTORICAL_SOURCE));
  assert.deepEqual(await qualifyOrdinaryHistoryCandidate({...historical,external:modelSdk().external}),{exports:13,bodyReads:0});
  await assert.rejects(qualifyReconciliationCandidate({...historical,external:modelSdk().external}));
  for(const mutate of [b=>b.files['linked-field/linked-field-reconciliation-callable-candidate.js']+='\n',b=>b.manifest.callableNames.pop()]){
    const changed=structuredClone(bundle);mutate(changed);await assert.rejects(qualifyReconciliationCandidate({...changed,external:modelSdk().external}));
  }
});

test('new reconciliation endpoint cannot lose fixed identity, resource caps or acquire a secret binding in the model qualifier',async()=>{
  for(const mutate of [e=>e.cpu=2,e=>e.serviceAccountEmail='default',e=>e.secretEnvironmentVariables=[{key:'OTHER_SECRET'}]]){
    const model=modelSdk(),original=model.external['firebase-functions/v2/https'].onCall;let registrations=0;
    model.external['firebase-functions/v2/https'].onCall=(v,fn)=>{const result=original(v,fn);
      if(++registrations===14)mutate(result.__endpoint);return result;};
    await assert.rejects(qualifyReconciliationCandidate({...buildReconciliationSource(historicalSdkRead),external:model.external}));
    assert.equal(registrations,14);assert.equal(model.counts.store+model.counts.key,0);
  }
});

test('reconciliation preparation refuses altered historical source, changed modules and unchanged dependency drift',()=>{
  for(const name of [...Object.keys(RECONCILIATION_SOURCE_PINS),'functions-employee-link/package.json','functions/ordinary-field-history.js']){
    assert.throws(()=>buildReconciliationSource(file=>file===name?Buffer.from('PRIVATE altered source'):historicalSdkRead(file)),/^Error: RECONCILIATION_SOURCE_DENIED$/);
  }
  assert.throws(()=>buildReconciliationSource(()=>{throw Error('PRIVATE missing source');}),/^Error: RECONCILIATION_SOURCE_DENIED$/);
});
