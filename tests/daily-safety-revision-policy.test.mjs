import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const {createDailySafetyRevisionProposal:propose,prepareDailySafetyRevisionBase:base,copyDailySafetyRevisionChanges:copyChanges}=createRequire(import.meta.url)('../functions/daily-safety-revision-policy.js');
const prior=()=>({id:'sheet-1',projectId:'p',formKey:'daily-safety-meeting',documentData:{items_discussed:'Original',languages:['English'],
  supervisor_signature:'Signed supervisor',supervisor_date:'2026-10-31',signIns:[{row:1,printName:'Employee',signature:'Signed employee'}]}});
test('revision proposal preserves signed original and clears every inherited signoff',()=>{
  const p=prior(),before=JSON.stringify(p),result=propose(p,{items_discussed:'Revised'});
  assert.equal(JSON.stringify(p),before);assert.equal(result.proposalOnly,true);assert.equal(result.requiresFreshSignoff,true);
  assert.equal(result.documentData.items_discussed,'Revised');assert.equal(result.documentData.supervisor_signature,'');
  assert.equal(result.documentData.supervisor_date,'');assert.equal(result.documentData.signIns[0].signature,'');
  result.documentData.signIns[0].printName='Changed';result.documentData.languages.push('Polish');assert.equal(JSON.stringify(p),before);
});
test('revision fingerprint binds parent content signatures identity project and form',()=>{
  const a=propose(prior(),{items_discussed:'Revised'});assert.match(a.parentFingerprint,/^[a-f0-9]{64}$/);
  assert.equal(propose(prior(),{items_discussed:'Revised'}).parentFingerprint,a.parentFingerprint);
  for(const change of [p=>p.id='other',p=>p.projectId='other',p=>p.formKey='ai-daily-safety',p=>p.documentData.signIns[0].signature='Other']){
    const p=prior();change(p);assert.notEqual(propose(p,{items_discussed:'Revised'}).parentFingerprint,a.parentFingerprint);
  }
});
test('revision refuses signature injection identity changes no-op unknown fields and malformed snapshots',()=>{
  for(const changes of [{},{items_discussed:'Original'},{signature:'Forged'},{signIns:[]},{supervisor_date:'now'},{projectId:'other'},{unknown:'x'}])
    assert.throws(()=>propose(prior(),changes),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});
  for(const mutate of [p=>p.projectId='../bad',p=>p.documentData.extra='unknown',p=>p.documentData.signIns=[null],p=>p.documentData.items_discussed='x'.repeat(16001)]){
    const p=prior();mutate(p);assert.throws(()=>propose(p,{notes:'New'}),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});
  }
});
test('revision traps untrusted getters without evaluating them or leaking provider text',()=>{
  let reads=0;const changes=Object.defineProperty({},'notes',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>propose(prior(),changes),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});assert.equal(reads,0);
  const p=prior();Object.defineProperty(p.documentData.signIns,'0',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>propose(p,{notes:'New'}),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});assert.equal(reads,0);
});
test('base refuses unsigned sheets and returns isolated unsigned data with unchanged content fingerprint',()=>{
  const p=prior(),before=JSON.stringify(p),b=base(p);
  assert.equal(b.parentFingerprint,propose(p,{notes:'New'}).parentFingerprint);
  assert.equal(b.documentData.items_discussed,'Original');b.documentData.signIns[0].printName='Changed';
  assert.equal(JSON.stringify(p),before);p.documentData.supervisor_signature='';p.documentData.signIns[0].signature='';
  assert.throws(()=>base(p),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});
});
test('revision changes normalized before asynchronous use without signature or object alias',()=>{
  const c={languages:['English'],notes:'New'},out=copyChanges(c);c.languages.push('Other');c.notes='Changed';
  assert.deepEqual(out,{languages:['English'],notes:'New'});
  for(const bad of [{languages:Array(13).fill('English')},{signIns:[]},{notes:'x'.repeat(16001)}])
    assert.throws(()=>copyChanges(bad),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});
});
test('existing crew provenance binds original snapshot but never transfers into revised signoff',()=>{
  const p=prior();Object.assign(p.documentData.signIns[0],{signedAt:'2026-10-31T12:00:00.000Z',source:'daily-access',dailyAccessSubmissionId:'a'.repeat(64)});
  const before=JSON.stringify(p),first=propose(p,{notes:'Revised'});
  assert.deepEqual(Object.keys(first.documentData.signIns[0]).sort(),['printName','row','signature']);
  assert.equal(first.documentData.signIns[0].signature,'');assert.equal(JSON.stringify(p),before);
  p.documentData.signIns[0].dailyAccessSubmissionId='b'.repeat(64);
  assert.notEqual(propose(p,{notes:'Revised'}).parentFingerprint,first.parentFingerprint);
});
test('partial malformed crew provenance and unsigned provenance refuse instead of inventing freshness',()=>{
  for(const extra of [{source:'daily-access'},{signedAt:'2026-10-31T12:00:00.000Z',source:'other',dailyAccessSubmissionId:'a'.repeat(64)},
    {signedAt:'invalid',source:'daily-access',dailyAccessSubmissionId:'a'.repeat(64)},
    {signedAt:'2026-10-31T12:00:00.000Z',source:'daily-access',dailyAccessSubmissionId:'../bad'},
    {signedAt:'2026-10-31T12:00:00.000Z',source:'daily-access',dailyAccessSubmissionId:'a'.repeat(64),signature:''},
    {printName:' ',signature:'Unidentified signer'}]){
    const p=prior();Object.assign(p.documentData.signIns[0],extra);
    assert.throws(()=>propose(p,{notes:'Revised'}),{message:'DAILY_SAFETY_REVISION_UNAVAILABLE'});
  }
});
