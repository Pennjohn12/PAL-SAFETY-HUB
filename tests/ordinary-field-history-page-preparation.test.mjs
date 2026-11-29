import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {PAL_ORDINARY_FIELD_HISTORY_MODE} from '../assets/js/ordinary-field-history.js';
const source=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
test('saved page prepares only disabled Staging ordinary reader, exact project/reset hooks and explicit actions without retiring ordinary workflows',()=>{
  assert.equal(PAL_ORDINARY_FIELD_HISTORY_MODE,'disabled');
  assert.match(source,/<section id="ordinary-field-secure-history" hidden/);
  const start=source.indexOf("  if (PAL_IS_STAGING && PAL_ORDINARY_FIELD_HISTORY_MODE === 'enabled')"),end=source.indexOf('  if (PAL_IS_STAGING) {',start+1);
  assert.ok(start>0&&end>start);const block=source.slice(start,end);
  assert.match(block,/readActivationMode:\(\)=>PAL_ORDINARY_FIELD_HISTORY_MODE/);
  assert.doesNotMatch(block,/getDocs|collectionGroup|localStorage|sessionStorage|URLSearchParams|\.getIdToken|\.list\(\);\s*root/);
  assert.match(block,/button.onclick = \(\) =>/);assert.match(block,/pagehide/);
  for(const text of ["ordinaryFieldHistory?.select({scope:'project',projectId:id,collection:'fieldForms'})",'ordinaryFieldHistory?.reset()'])assert.ok(source.includes(text));
  assert.ok(source.includes('currentProject = { ...data, id };'));
  for(const name of ['saveProjectFieldFormOrQueue','editFieldFormDailySafety','startEmployeeFormReuse','loadProjectFieldForms','loadSafetyRecordFieldForms'])assert.ok(source.includes(name));
  assert.doesNotMatch(fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8'),/createOrdinaryFieldHistoryCallableCandidate/);
});
