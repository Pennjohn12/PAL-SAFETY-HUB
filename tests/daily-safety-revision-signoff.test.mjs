import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const {prepareDailySafetyRevisionSignoff:plan,assessDailySafetyRevisionSignoff:assess}=createRequire(import.meta.url)('../functions/daily-safety-revision-signoff-policy.js');
const revision=()=>({revisionId:'r_'+'a'.repeat(64),projectId:'project-1',parentFingerprint:'b'.repeat(64),formKey:'daily-safety-meeting',
  documentData:{items_discussed:'Changed content',supervisor_printed_name:'Supervisor',supervisor_signature:'',supervisor_date:'',
    signIns:[{row:1,printName:'Same name',signature:''},{row:2,printName:'Same name',signature:''},{row:3,printName:' ',signature:''}]}});
const proofs=r=>plan(r).slots.map(s=>({slotId:s.slotId,revisionFingerprint:plan(r).revisionFingerprint,actorUid:'uid-'+s.slotId.replace(':','-'),signature:'Fresh signature',confirmed:true}));
const denied={message:'DAILY_SAFETY_REVISION_SIGNOFF_DENIED'};
test('signoff plan requires supervisor and every listed slot without collapsing duplicate names',()=>{
  const r=revision(),before=JSON.stringify(r),p=plan(r);
  assert.deepEqual(p.slots.map(s=>s.slotId),['supervisor','attendee:0','attendee:1']);
  assert.equal(p.slots[1].displayName,p.slots[2].displayName);assert.equal(JSON.stringify(r),before);
  assert.equal(Object.isFrozen(p.slots[0]),true);assert.equal(Object.isFrozen(r),false);
});
test('every incomplete subset stays incomplete; even full shape coverage never authorizes completion',()=>{
  const r=revision(),all=proofs(r);
  for(let mask=0;mask<8;mask++){
    const selected=all.filter((_,i)=>mask&(1<<i)),result=assess(r,selected);
    assert.equal(result.allRequiredEvidencePresent,mask===7);assert.equal(result.missingSlotIds.length,3-selected.length);
    assert.equal(result.authorizesCompletion,false);
  }
});
test('no-attendee sheet still needs supervisor and blank supervisor label confers no authority',()=>{
  const r=revision();r.documentData.signIns=[];r.documentData.supervisor_printed_name='';
  assert.deepEqual(plan(r).slots,[{slotId:'supervisor',kind:'supervisor',displayName:''}]);
  assert.deepEqual(assess(r,[]).missingSlotIds,['supervisor']);assert.equal(assess(r,proofs(r)).authorizesCompletion,false);
});
test('signatures bind exact revision project parent form content supervisor and attendee order',()=>{
  const original=revision(),p=proofs(original);
  for(const mutate of [r=>r.revisionId='r_'+'c'.repeat(64),r=>r.projectId='other',r=>r.parentFingerprint='c'.repeat(64),
    r=>r.formKey='ai-daily-safety',r=>r.documentData.items_discussed='Changed again',r=>r.documentData.supervisor_printed_name='Other',
    r=>r.documentData.signIns.reverse(),r=>r.documentData.signIns[0].printName='Other']){
    const r=revision();mutate(r);assert.notEqual(plan(r).revisionFingerprint,plan(original).revisionFingerprint);
    assert.throws(()=>assess(r,p),denied);
  }
});
test('duplicates unknown slots absent confirmation invalid UID or blank signatures deny',()=>{
  const r=revision();
  for(const mutate of [p=>p.push(p[0]),p=>p[0].slotId='attendee:99',p=>p[0].confirmed=false,p=>p[0].actorUid='../bad',
    p=>p[0].signature=' ',p=>p[0].role='admin',p=>p[0].revisionFingerprint='0'.repeat(64)]){
    const p=proofs(r);mutate(p);assert.throws(()=>assess(r,p),denied);
  }
});
test('inherited signatures or dates never count as fresh revision approval',()=>{
  for(const mutate of [r=>r.documentData.supervisor_signature='Old',r=>r.documentData.supervisor_date='2026-10-31',
    r=>r.documentData.signIns[0].signature='Old']){
    const r=revision();mutate(r);assert.throws(()=>plan(r),denied);
  }
});
test('getters sparse arrays oversized receipts and malformed shape deny without private callback execution',()=>{
  let reads=0;const r=revision(),p=proofs(r);Object.defineProperty(p[0],'signature',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>assess(r,p),denied);assert.equal(reads,0);
  assert.throws(()=>assess(r,Array(2)),denied);assert.throws(()=>assess(r,Array(152).fill({})),denied);
  Object.defineProperty(r.documentData,'notes',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>plan(r),denied);assert.equal(reads,0);
});
test('source identity gaps do not turn typed-name or same-UID evidence into attestation authority',()=>{
  const r=revision(),p=proofs(r);for(const row of p)row.actorUid='same-uid';
  const result=assess(r,p);assert.equal(result.allRequiredEvidencePresent,true);assert.equal(result.authorizesCompletion,false);
  // Deliberately not a signer-eligibility assertion: a qualified trusted reader
  // must decide actual slot-to-UID binding; this pure coverage helper cannot.
});
