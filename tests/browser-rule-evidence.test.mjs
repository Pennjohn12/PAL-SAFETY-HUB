import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {BROWSER_MARKERS,classifyBrowserRuleEvidence as check} from '../tools/package8-browser-rule-evidence.mjs';
const summary=['ok 1 - linked field browser rules enforce exact ownership boundaries',
  '# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0'];
const lines=BROWSER_MARKERS.map(s=>'# '+s);
const pass=[...lines,...summary].join('\n')+'\n';
test('complete nine markers require matching exact successful TAP outcome and child exit',()=>{
  assert.equal(check(pass,'',0).pass,true);assert.equal(check(pass.replaceAll('\n','\r\n'),'',0).pass,true);
  for(const text of [pass.replace('# pass 1','# pass 0'),pass+'# tests 1\n',pass.replace('# skipped 0','# skipped 1'),
    pass+'not ok 2 - unexpected\n',pass.replace('ok 1 - linked','ok 1 - unexpected linked'),pass+'Bail out!\n'])assert.equal(check(text,'',0).pass,false);
  assert.equal(check(pass,'',1).pass,false);
});
test('each exact progress prefix is bounded; missing reordered duplicated extra unframed or stderr markers deny',()=>{
  for(let i=0;i<lines.length;i++){
    const result=check(lines.slice(0,i).join('\n'),'private token/path ignored',1);
    assert.equal(result.pass,false);assert.equal(result.phase,i?BROWSER_MARKERS[i-1]:'NOT_OBSERVED');
  }
  for(const text of [pass.replace(lines[2]+'\n',''),pass+lines[0],pass+'# P8_FIELD_BROWSER_PRIVATE\n',
    pass.replace(lines[0],BROWSER_MARKERS[0]),pass.replace(lines[0],lines[1]),pass+'# P8_FIELD_BROWSER_SDK_CLOSE_FAILED\n']){
    assert.deepEqual(check(text,'',0),{pass:false,phase:'EVIDENCE_INVALID'});
  }
  assert.equal(check(pass,lines[0],0).phase,'EVIDENCE_INVALID');
  assert.equal(check('x'.repeat(2097153),'',0).phase,'EVIDENCE_INVALID');
});
test('actual entry defers retained SDK import to matrix loader after exact scope and explicit one-run guard',()=>{
  const source=fs.readFileSync(new URL('./security-emulator/package8-linked-field-browser.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(source.indexOf('requireBrowserDemoScope(process.env)')<source.indexOf("test('linked"));
  assert.match(source,/PAL_APPROVED_BROWSER_MATRIX!=='CONTROL_ROOM_ONE_RUN'/);
  assert.match(source,/loadSdk:\(\)=>guardedBrowserSdkImport/);
  assert.doesNotMatch(source,/from ['"]firebase|from ['"]@firebase|clearFirestore|fetch\(|https?:\/\//);
});
test('a real child Node test reporter frames the exact nine markers as expected, without any SDK',()=>{
  const fixture=fileURLToPath(new URL('./browser-rule-tap-fixture.mjs',import.meta.url));
  const env={...process.env,PAL_BROWSER_TAP_FIXTURE:'SOURCE_ONLY'};
  delete env.NODE_TEST_CONTEXT; // Independent child reporter, not recursive test worker.
  const child=spawnSync(process.execPath,['--test','--test-reporter=tap','--test-concurrency=1',fixture],{
    env,encoding:'utf8',timeout:10000,maxBuffer:32768,windowsHide:true});
  assert.equal(child.status,0,child.stderr);assert.equal(child.stderr,'');assert.equal(check(child.stdout,child.stderr,child.status).pass,true);
});
