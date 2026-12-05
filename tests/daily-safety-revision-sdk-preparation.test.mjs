import test from 'node:test';
import assert from 'node:assert/strict';
import {buildDailySafetyRevisionSource} from '../tools/package8-daily-safety-revision-source.mjs';
import {qualifyDailySafetyRevisionCandidate} from '../tools/package8-daily-safety-revision-sdk-qualifier.mjs';
import {modelSdk} from './helpers/linked-field-sdk-model.mjs';
import fs from 'node:fs';
import {sha} from '../tools/package8-legacy-incident-candidate.mjs';
function model(){const m=modelSdk();class Timestamp{get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  m.external['firebase-admin/firestore'].Timestamp=Timestamp;m.external['firebase-admin'].firestore.Timestamp=Timestamp;return m;}
test('complete65-file model qualifies17 disabled endpoints and8 explicit disabled revision methods without requests',async()=>{
  const m=model(),result=await qualifyDailySafetyRevisionCandidate({...buildDailySafetyRevisionSource(),external:m.external});
  assert.deepEqual(result,{exports:17,revisionMethods:8,requestAttempts:0,bodyReads:0});assert.deepEqual(m.counts,{store:0,key:0,initialized:1});
});
test('new qualifier rejects source manifest missing module factory drift and wrong SDK timestamp representation',async()=>{
  for(const mutate of [b=>delete b.files['linked-field/daily-safety-revision-assignment-service.js'],b=>b.manifest.revisionFactory='linked-field-candidate.js',
    b=>b.files['linked-field/daily-safety-revision-signature-service.js']+='\n']){
    const b=structuredClone(buildDailySafetyRevisionSource());mutate(b);await assert.rejects(qualifyDailySafetyRevisionCandidate({...b,external:model().external}));
  }
  await assert.rejects(qualifyDailySafetyRevisionCandidate({...buildDailySafetyRevisionSource(),external:modelSdk().external}));
});
test('new gated worker preserves reviewed SDK provenance network guard app disposal and pre-import one-attempt marker',()=>{
  const old=fs.readFileSync('tools/package8-server-pending-sdk-check.mjs');assert.equal(sha(old),'7201da722c9c29d3794e19226ab81fcc638c1853ff99f19e04bb0100977dcd64');
  let source=fs.readFileSync('tools/package8-daily-safety-revision-sdk-check.mjs','utf8');
  assert.ok(source.indexOf("fs.openSync(path.join(root,'SDK_STARTED'),'wx')")<source.indexOf("stage='SDK';"));
  assert.match(source,/fs\.fsyncSync\(marker\)/);assert.match(source,/METADATA_SERVER_DETECTION!=='none'/);
  source=source.replace(/^\/\/ Derived[^\n]*\n/,'').replace("import {buildDailySafetyRevisionSource as buildServerPendingSource} from './package8-daily-safety-revision-source.mjs';","import {buildServerPendingSource} from './package8-server-pending-source.mjs';")
    .replace("import {qualifyDailySafetyRevisionCandidate as qualifyServerPendingCandidate} from './package8-daily-safety-revision-sdk-qualifier.mjs';","import {qualifyServerPendingCandidate} from './package8-server-pending-sdk-qualifier.mjs';")
    .replaceAll('pal-p8-daily-revision-sdk-r01','pal-p8-server-pending-sdk-r02').replaceAll('demo-pal-daily-revision-sdk','demo-pal-server-pending-sdk')
    .replaceAll('PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json','PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json')
    .replaceAll('5ea90b303281010aab925662f8a7ad74a1a44ee247c411117180b566a996e91d','f1037fe58c1abb089b4f4f539b2aa2aeafa8f9b1288744b2ed4b4c23f58b0849')
    .replaceAll('--approved-daily-revision-sdk','--approved-server-pending-sdk').replaceAll('P8_DAILY_REVISION','P8_SERVER_PENDING')
    .replace("process.env.METADATA_SERVER_DETECTION!=='none'||",'')
    .replace("const marker=fs.openSync(path.join(root,'SDK_STARTED'),'wx');\n    try{fs.writeFileSync(marker,'P8_SERVER_PENDING_SDK_STARTED');fs.fsyncSync(marker);}finally{fs.closeSync(marker);}\n    ",'')
    .replace('|EIGHT_DISABLED_METHODS','');
  assert.equal(source.replaceAll('\r\n','\n'),old.toString().replaceAll('\r\n','\n'));
});
test('runner pins current exact inputs and refuses unapproved entry before helpers or workspace creation',()=>{
  const source=fs.readFileSync('tools/package8-daily-safety-revision-sdk-run.ps1','utf8');
  assert.ok(source.indexOf('SPECIFIC_APPROVAL_REQUIRED')<source.indexOf("$repo="));
  for(const [name,bytes,pin]of [['tools/package8-daily-safety-revision-sdk-check.mjs',9261,'8ee7da5dae9ef77945403edcf978b50a63593f749fec8b554e459c6cba7e3bc5'],
    ['tools/package8-daily-safety-revision-sdk-qualifier.mjs',3952,'090951fa0cbe841f4d61dad96b18cb2e748deb21f0a7918f56e56fd990e06a10'],
    ['tools/package8-daily-safety-revision-source.mjs',6544,'addf80f17e8e7d07f69417c15ba5ad0c64ee5e46df0319f6b2408ef2bce9284c'],
    ['PAL_CONTROL/PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json',27443,'5ea90b303281010aab925662f8a7ad74a1a44ee247c411117180b566a996e91d']]){
    const raw=fs.readFileSync(name);assert.equal(raw.length,bytes);assert.equal(sha(raw),pin);assert.ok(source.includes(bytes+" '"+pin+"'"));
  }
  assert.equal((source.match(/Invoke-Sdk14Process \$node/g)||[]).length,2);assert.match(source,/'offline' 10000 1048576/);assert.match(source,/'node' 30000 65536/);
  assert.ok(source.indexOf('Require-Absent $root')<source.indexOf('Initialize-SecureWorkspace $root'));
  assert.match(source,/FileMode\]::CreateNew/);assert.match(source,/'METADATA_SERVER_DETECTION'='none'/);assert.match(source,/finally\{if\(\$null -ne \$lock\)\{\$lock.Dispose\(\)\}\}/);
});
