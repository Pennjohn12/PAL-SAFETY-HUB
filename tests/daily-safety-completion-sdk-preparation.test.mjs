import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDailyCompletionSource} from '../tools/package8-daily-completion-source.mjs';
import {qualifyDailyCompletionCandidate} from '../tools/package8-daily-completion-sdk-qualifier.mjs';
import {modelSdk} from './helpers/linked-field-sdk-model.mjs';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url)),sha=b=>createHash('sha256').update(b).digest('hex');
function model(){const m=modelSdk();class Timestamp{get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  m.external['firebase-admin/firestore'].Timestamp=Timestamp;m.external['firebase-admin'].firestore.Timestamp=Timestamp;return m;}
test('new69 model qualifier checks17 disabled endpoints and10 inactive internal methods with zero request attempts',async()=>{
  const m=model();assert.deepEqual(await qualifyDailyCompletionCandidate({...buildDailyCompletionSource(),external:m.external}),
    {exports:17,internalMethods:10,requestAttempts:0,bodyReads:0});assert.deepEqual(m.counts,{store:0,key:0,initialized:1});
});
test('new69 qualifier rejects missing changed extra modules and manifest drift before SDK composition',async()=>{
  for(const mutate of [b=>delete b.files[b.manifest.completionFactory],b=>b.files['untrusted.js']='',
    b=>b.files['linked-field/daily-safety-revision-signature-v2-service.js']+=' ',b=>b.manifest.scope='untrusted']){
    const b=buildDailyCompletionSource();mutate(b);const m=model();await assert.rejects(qualifyDailyCompletionCandidate({...b,external:m.external}));assert.equal(m.counts.initialized,0);
  }
});
test('new checker preserves complete old guard peer provenance one-attempt and app disposal body exactly',()=>{
  let current=read('tools/package8-daily-completion-sdk-check.mjs').toString(),old=read('tools/package8-daily-safety-revision-sdk-check.mjs').toString();
  current=current.replace('buildDailyCompletionSource as buildServerPendingSource','buildDailySafetyRevisionSource as buildServerPendingSource')
    .replace('qualifyDailyCompletionCandidate as qualifyServerPendingCandidate','qualifyDailySafetyRevisionCandidate as qualifyServerPendingCandidate')
    .replaceAll('package8-daily-completion','package8-daily-safety-revision').replaceAll('pal-p8-daily-completion-sdk-r01','pal-p8-daily-revision-sdk-r01')
    .replaceAll('demo-pal-daily-completion-sdk','demo-pal-daily-revision-sdk').replaceAll('P8_DAILY_COMPLETION_SDK','P8_DAILY_REVISION_SDK')
    .replaceAll('--approved-daily-completion-sdk','--approved-daily-revision-sdk').replaceAll('PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json','PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json')
    .replaceAll(sha(read('PAL_CONTROL/PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json')),sha(read('PAL_CONTROL/PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json')))
    .replaceAll('TEN_DISABLED_METHODS','EIGHT_DISABLED_METHODS');
  assert.equal(current.replace(/^\/\/ Derived[^\n]*\n/,''),old.replace(/^\/\/ Derived[^\n]*\n/,''));
});
test('new SDK runner pins exact inputs and keeps source10s SDK30s fresh-root create-new gates',()=>{
  const runner=read('tools/package8-daily-completion-sdk-run.ps1').toString();
  for(const p of ['tools/package8-daily-completion-sdk-check.mjs','tools/package8-daily-completion-source.mjs',
    'tools/package8-daily-completion-sdk-qualifier.mjs','PAL_CONTROL/PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json',
    'tools/package8-daily-safety-revision-source.mjs','tools/package8-daily-safety-revision-sdk-qualifier.mjs']){
    const b=read(p);assert.ok(runner.includes(' '+b.length+" '"+sha(b)+"'"),p);
  }
  assert.match(runner,/offline' 10000 1048576/);assert.match(runner,/node' 30000 65536/);
  assert.match(runner,/Require-ExactWorkspaceAcl \$retained;Require-Absent \$root/);
  assert.match(runner,/pal-p8-daily-completion-sdk-r01/);assert.match(runner,/sdk-check.lock'\),\[IO.FileMode\]::CreateNew/);
  assert.ok(runner.indexOf('SPECIFIC_APPROVAL_REQUIRED')<runner.indexOf('Import-ReviewedDefinitions'));
});
