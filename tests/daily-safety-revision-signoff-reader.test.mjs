import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionService:createAuthor}=require('../functions/daily-safety-revision-service.js');
const {createDailySafetyRevisionSignoffReader:createReader}=require('../functions/daily-safety-revision-signoff-reader.js');
const module={exports:{}};new Function('module','exports',buildLegacyIncidentCandidates().policy)(module,module.exports);
const canUseLegacyFieldForm=module.exports.canUseLegacyFieldForm,denied={code:'permission-denied',message:'Daily safety signoff is unavailable.'};
async function setup(){
  const f=fixture();let mode='enabled';f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  Object.assign(f.docs.get('users/auth-1'),{role:'foreman',accessLevel:'foreman'});f.docs.get('projects/project-1').foremanUids=['auth-1'];
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
  const options={...f.options,now:()=>1000,readActivationMode:()=>mode,canUseLegacyFieldForm};
  const original={formKey:'daily-safety-meeting',documentData:{notes:'Original',supervisor_signature:'Old supervisor',supervisor_date:'2026-10-31',
    signIns:[{printName:'Synthetic attendee',signature:'Old attendee'}]}};
  f.docs.set('projects/project-1/fieldForms/sheet-1',original);
  const author=createAuthor(options),base=await author.getBase({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
  const created=await author.createRevision({auth,data:{projectId:'project-1',parentId:'sheet-1',expectedParentFingerprint:base.parentFingerprint,
    changes:{notes:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}});
  const {serverTimestamp,...readOptions}=options,reader=createReader(readOptions);
  const selector={projectId:'project-1',revisionId:created.revisionId,slotId:'supervisor'};
  const run=()=>f.options.db.runTransaction(tx=>reader.authorizeStoredSignerInTransaction(tx,auth,selector),{maxAttempts:3});
  const row=()=>f.docs.get('projects/project-1/fieldForms/'+created.revisionId);
  return {...f,reader,selector,row,run,authRequest:auth,setMode:v=>mode=v};
}
test('actual authoring receipt trio and parent allow current assigned supervisor; attendee remains held without mappings',async()=>{
  const f=await setup(),before=structuredClone([...f.docs]);assert.equal((await f.run()).allowed,true);
  f.selector.slotId='attendee:0';assert.deepEqual(await f.run(),{allowed:false,status:'held-unresolved-signer',authorizesCompletion:false});
  assert.deepEqual([...f.docs],before);assert.equal(f.counts().commits,1);
});
test('trusted adapter rejects injected revision role slotBinding and malformed selectors before reading provider',async()=>{
  for(const patch of [{slotBinding:{}},{revision:{}},{role:'admin'},{revisionId:'legacy-sheet'},{projectId:'../bad'},{slotId:'attendee:-1'}]){
    const f=await setup();Object.assign(f.selector,patch);const authReads=f.counts().authReads;
    await assert.rejects(f.run(),denied);assert.equal(f.counts().authReads,authReads);
  }
});
test('missing or corrupt revision operation audit or timestamp denies without repair',async()=>{
  for(const mutate of [f=>f.docs.delete('dailySafetyRevisionOperations/'+f.row().operationId),
    f=>f.docs.delete('dailySafetyRevisionAudits/'+f.row().operationId),f=>f.row().signoffRequirement.slots.pop(),
    f=>f.row().state='complete',f=>f.row().createdBy='other',f=>f.row().documentData.notes='Changed',
    f=>f.docs.get('dailySafetyRevisionOperations/'+f.row().operationId).createdAt.nanoseconds++,
    f=>f.docs.get('dailySafetyRevisionAudits/'+f.row().operationId).event='other']){
    const f=await setup();mutate(f);const before=structuredClone([...f.docs]);await assert.rejects(f.run(),denied);
    assert.deepEqual([...f.docs],before);assert.equal(f.counts().commits,1);
  }
});
test('parent drift marker spoofing or signature loss refuses instead of legacy fallback',async()=>{
  for(const mutate of [r=>r.documentData.notes='Changed original',r=>r.schemaVersion='spoof',r=>r.formKey='incident-report',
    r=>{r.documentData.supervisor_signature='';r.documentData.signIns[0].signature='';},r=>r.projectId='other']){
    const f=await setup();mutate(f.docs.get('projects/project-1/fieldForms/sheet-1'));await assert.rejects(f.run(),denied);
  }
});
test('fresh stored-reader authorization rejects project reassignment disabled Auth and activation withdrawal',async()=>{
  for(const mutate of [f=>f.auth.disabled=true,f=>f.setMode('disabled'),f=>f.docs.get('projects/project-1').foremanUids=[],
    f=>f.docs.get('users/auth-1').operationLock='busy']){
    const f=await setup();mutate(f);await assert.rejects(f.run(),denied);assert.equal(f.counts().commits,1);
  }
});
test('selectors detach before waits and untrusted getters never execute',async()=>{
  const f=await setup(),p=f.run();f.selector.slotId='attendee:999';assert.equal((await p).slotId,'supervisor');
  const g=await setup();let reads=0;Object.defineProperty(g.selector,'slotId',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  await assert.rejects(g.run(),denied);assert.equal(reads,0);
  const h=await setup(),pending=h.run();h.authRequest.uid='replaced-during-await';
  assert.equal((await pending).actorUid,'auth-1'); // Server Auth also snapshots before async context reads.
});
test('no attendee mapping field can be injected into canonical current revision to grant self signing',async()=>{
  const f=await setup();f.selector.slotId='attendee:0';f.row().slotBinding={authUid:'auth-1',employeeId:'employee-1'};
  await assert.rejects(f.run(),denied);assert.equal(f.counts().commits,1);
});
