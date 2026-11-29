import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildUploadMethodsR02Source,reviewRetainedSnapshotDifference,R02_RETAINED_PIN} from '../tools/package6-upload-methods-r02-source.mjs';
const before=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-provider-sdk-r01/retained-source.json','utf8'));
const after=structuredClone(before);after.totals.entries=5719;after.totals.skippedFiles=37;after.manifestSha256=R02_RETAINED_PIN;
test('exact observed excluded-entry difference is review-only, never historical parity or automatic approval',()=>{
  const r=reviewRetainedSnapshotDifference(before,after);assert.equal(r.approved,false);assert.equal(r.fullHistoricalLayoutRestored,false);
  assert.equal(r.excludedEntryDifference,4006);assert.equal(r.loadedSourceAndAliasGuardsChanged,false);
});
test('any source, link, scope, counter or pin change rejects the proposed snapshot comparison',()=>{
  for(const alter of [m=>m.files[0].sha256='0'.repeat(64),m=>m.links[0].target='foreign',m=>m.root+='-other',m=>m.coverage.loadedGraph=true,m=>m.totals.entries++,m=>m.manifestSha256='0'.repeat(64)]){
    const changed=structuredClone(after);alter(changed);assert.throws(()=>reviewRetainedSnapshotDifference(before,changed));
  }
});
test('r02 changes only the fresh scope and exact snapshot pin while retaining loaded-file guards and five cases',()=>{
  const built=buildUploadMethodsR02Source();assert.equal(built.executed,false);
  const original=fs.readFileSync(new URL('../tools/package6-upload-flow-runtime-methods-check.mjs',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(built.child,original.replaceAll('pal-p6-upload-methods-sdk-r01','pal-p6-upload-methods-sdk-r02').replace('6415a5c1aa041e1c3bc43ca612cca8d3d5a69fc0039cf37d6ab2c7d621e3f239',R02_RETAINED_PIN));
  assert.match(built.proof,/120000,30000/);assert.match(built.runner,/METHOD_CASES_5/);assert.match(built.runner,/Require-ExactWorkspaceAcl/);
  assert.match(built.child,/MODULE_NOT_FOUND/);assert.match(built.child,/LOAD_CONTENT_DRIFT/);assert.doesNotMatch(built.child,/retained-layout-repair/);
  assert.throws(()=>buildUploadMethodsR02Source(()=>Buffer.from('drift')));
});
