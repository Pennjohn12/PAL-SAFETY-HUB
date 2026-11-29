import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createSensitiveSeparationRulesFixture,cleanupSensitiveRulesFixture,requireP6RulesScope,runSensitiveSeparationRulesMatrix,P6_PROJECT,P6_HOST} from './security-emulator/package6-sensitive-separation-rules-matrix.mjs';
import {classifyP6Rules,P6_RULE_MARKERS} from '../tools/package6-sensitive-rules-evidence.mjs';
const env={GCLOUD_PROJECT:P6_PROJECT,GOOGLE_CLOUD_PROJECT:P6_PROJECT,FIRESTORE_EMULATOR_HOST:P6_HOST,PAL_APPROVED_P6_RULES:'CONTROL_ROOM_ONE_RUN'};
test('prepared fixture owns exactly24 disjoint paths with19 synthetic seeds and required private legacy and positive controls',()=>{
  const f=createSensitiveSeparationRulesFixture('synthetic-p6-owner');assert.equal(f.manifest.length,24);assert.equal(f.seeded.length,19);assert.equal(f.attempts.length,5);
  assert.equal(f.actors.length,5);assert.ok(f.seeded.every(([,r])=>r.fixtureOwner===f.owner));
  assert.ok(f.actors.some(a=>a.role==='reviewer'));assert.ok(f.names.oldIntake&&f.names.privatePayroll&&f.names.attendance);
});
test('scope and consumed-approval guard reject before SDK loader invocation',async()=>{
  let loads=0;
  for(const bad of [{...env,GCLOUD_PROJECT:'pal-safety-hub-staging'},{...env,PAL_APPROVED_P6_RULES:''},{...env,FIRESTORE_EMULATOR_HOST:'localhost:8096'},{...env,GOOGLE_APPLICATION_CREDENTIALS:'forbidden'}]){
    assert.throws(()=>requireP6RulesScope(bad));await assert.rejects(runSensitiveSeparationRulesMatrix({env:bad,loadSdk:()=>loads++}));
  }assert.equal(loads,0);
});
test('exact cleanup validates all24 expected contents before deletes and preserves mismatched or foreign records',async()=>{
  const f=createSensitiveSeparationRulesFixture('synthetic-p6-owner');
  for(const tamper of [null,'changed','foreign']){
    const records=new Map(f.seeded.map(([p,r])=>[p,structuredClone(r)]));if(tamper)records.get(f.names.privatePayroll)[tamper==='foreign'?'fixtureOwner':'extra']='different';
    let reads=0,deletes=0;
    const api={doc:(_,p)=>p,getDoc:async p=>{reads++;return {exists:()=>records.has(p),data:()=>structuredClone(records.get(p))};},deleteDoc:async p=>{assert.ok(reads>=48);deletes++;records.delete(p);}};
    const environment={withSecurityRulesDisabled:fn=>fn({firestore:()=>({})})};
    if(tamper){await assert.rejects(cleanupSensitiveRulesFixture(f,api,environment));assert.equal(deletes,0);}
    else{await cleanupSensitiveRulesFixture(f,api,environment);assert.equal(deletes,19);assert.equal(records.size,0);}
  }
});
test('fixed evidence parser requires all ten ordered stages one successful test zero stderr and rejects extra text or missing cleanup',()=>{
  const name='sensitive payroll rules deny direct private access and preserve ordinary attendance';
  const lines=['TAP version 13',...P6_RULE_MARKERS.map(m=>'# '+m),'# Subtest: '+name,'ok 1 - '+name,'  ---','  duration_ms: 1.2',"  type: 'test'",'  ...','1..1','# tests 1','# suites 0','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0','# duration_ms 2.4'];
  const good=lines.join('\n');assert.equal(classifyP6Rules(good,'',0).pass,true);
  for(const text of [good+'\nprivate SDK error',good.replace('# pass 1','# pass 0'),good.replace('# suites 0','# suites 1'),good.replace('# '+P6_RULE_MARKERS.at(-1),''),good.replace('# '+P6_RULE_MARKERS[1],'# '+P6_RULE_MARKERS[0])])assert.equal(classifyP6Rules(text,'',0).pass,false);
  assert.equal(classifyP6Rules(good,'private',0).pass,false);assert.equal(classifyP6Rules(good,'',1).pass,false);
});
test('prepared supervised runner pins exact current inputs exclusive lock durable marker fixed roots and no browser launch',()=>{
  const runner=fs.readFileSync(new URL('../tools/package6-sensitive-rules-run.ps1',import.meta.url),'utf8');
  for(const m of runner.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) (\d+) '([a-f0-9]{64})'/g)){
    const b=fs.readFileSync(new URL('../'+m[1].replaceAll('\\','/'),import.meta.url));assert.equal(b.length,Number(m[2]),m[1]);assert.equal(createHash('sha256').update(b).digest('hex'),m[3],m[1]);
  }
  assert.match(runner,/'emulator' 180000 2097152/);assert.match(runner,/'emulator' 90000 2097152/);assert.match(runner,/'RUN_STARTED'\),\[IO.FileMode\]::CreateNew/);
  assert.match(runner,/New-RulesAffectedKeysRunLock \$control \$tempParent/);assert.ok(runner.includes('pal-p6-sensitive-rules-runtime-r01'));
  assert.ok(!runner.includes('Start-Process'));assert.ok(!runner.includes('Remove-Item'));
});
