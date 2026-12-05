import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {buildServerPendingSource,PENDING_SOURCE_PINS} from '../tools/package8-server-pending-source.mjs';
import {buildPatchedReconciliationSource,RECONCILIATION_SOURCE_PINS} from '../tools/package8-reconciliation-source.mjs';
import {qualifyServerPendingCandidate} from '../tools/package8-server-pending-sdk-qualifier.mjs';
import {qualifyReconciliationCandidate} from '../tools/package8-ordinary-history-sdk-check.mjs';
import {modelSdk} from './helpers/linked-field-sdk-model.mjs';
import {sha} from '../tools/package8-legacy-incident-candidate.mjs';
function assertSessionSuccessor(manifest,historical){
  const source='functions/linked-field-submission-session.js',old=historical.files.find(r=>r.source===source),current=manifest.files.find(r=>r.source===source);
  assert.ok(old&&current);assert.equal(old.sourceSha256,'c4b57c344b16acdd930b73e20dcb92e2cffeb8c5a5226153f089020cfcb1482e');
  assert.equal(current.sourceSha256,RECONCILIATION_SOURCE_PINS[source]);assert.notEqual(current.sha256,old.sha256);
  assert.deepEqual({...manifest,files:manifest.files.map(r=>r.source===source?old:r)},historical);
}
test('current preparation provenance permits only reviewed session activation successor without rewriting historical manifest',()=>{
  for(const [file,pin] of [['tools/package8-legacy-backend-source.mjs',RECONCILIATION_SOURCE_PINS['tools/package8-legacy-backend-source.mjs']],
    ['tools/package8-reconciliation-source.mjs',PENDING_SOURCE_PINS['tools/package8-reconciliation-source.mjs']]])assert.equal(sha(fs.readFileSync(file)),pin,file);
  const candidate=buildServerPendingSource();
  assertSessionSuccessor(candidate.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json')));
  for(const row of candidate.manifest.files)assert.equal(sha(candidate.files[row.path]),row.sha256,row.path);
});
test('new54-file17-route closure preserves every qualified baseline file except generated composition and keeps disabled activation',()=>{
  const b=buildServerPendingSource(),old=buildPatchedReconciliationSource();
  assertSessionSuccessor(b.manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json')));
  assert.equal(b.manifest.files.length,54);assert.equal(b.manifest.canonicalFiles,36);assert.equal(b.manifest.callableNames.length,17);
  for(const [name,body] of Object.entries(old.files))if(name!==old.manifest.main)assert.equal(b.files[name],body,name);
  for(const row of b.manifest.files){assert.equal(sha(b.files[row.path]),row.sha256);assert.equal(Buffer.byteLength(b.files[row.path]),row.bytes);if(row.path.endsWith('.js'))new vm.Script(b.files[row.path]);}
  assert.ok(b.files['.env.pal-safety-hub-staging'].includes('PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled'));
});
test('complete17-route default composition has exact caps and34 anonymous/disabled guards without body backend or key access',async()=>{
  const b=buildServerPendingSource(),model=modelSdk();
  assert.deepEqual(await qualifyServerPendingCandidate({...b,external:model.external}),{exports:17,bodyReads:0});
  assert.deepEqual(model.counts,{store:0,key:0,initialized:1});
  await assert.rejects(qualifyReconciliationCandidate({...b,external:modelSdk().external}));
  await assert.rejects(qualifyServerPendingCandidate({...buildPatchedReconciliationSource(),external:modelSdk().external}));
});
test('pending-route cap identity or secret drift is rejected in complete default composition, not accepted as old qualifier credit',async()=>{
  for(const mutate of [e=>{e.maxInstances=2;},e=>{e.serviceAccountEmail='default';},e=>{e.secretEnvironmentVariables=[{key:'OTHER'}];}]){
    const m=modelSdk(),original=m.external['firebase-functions/v2/https'].onCall;let registrations=0;
    m.external['firebase-functions/v2/https'].onCall=(v,fn)=>{const r=original(v,fn);if(++registrations===15)mutate(r.__endpoint);return r;};
    await assert.rejects(qualifyServerPendingCandidate({...buildServerPendingSource(),external:m.external}));assert.equal(registrations,17);assert.equal(m.counts.store+m.counts.key,0);
  }
});
test('source pins missing altered modules or altered candidate manifest cannot launder an unreviewed dependency or route',async()=>{
  for(const name of Object.keys(PENDING_SOURCE_PINS))assert.throws(()=>buildServerPendingSource(p=>p===name?Buffer.from('PRIVATE altered'):fs.readFileSync(p)),/^Error: SERVER_PENDING_SOURCE_DENIED$/);
  assert.throws(()=>buildServerPendingSource(()=>{throw Error('PRIVATE missing');}),/^Error: SERVER_PENDING_SOURCE_DENIED$/);
  for(const change of [b=>{b.files['linked-field/linked-field-pending-transaction.js']+='\n';},b=>{b.manifest.callableNames.pop();}]){
    const b=structuredClone(buildServerPendingSource());change(b);await assert.rejects(qualifyServerPendingCandidate({...b,external:modelSdk().external}));
  }
});
