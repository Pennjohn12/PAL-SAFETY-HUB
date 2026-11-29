import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionService:createAuthor}=require('../functions/daily-safety-revision-service.js');
const {createDailySafetyRevisionSignatureService:create}=require('../functions/daily-safety-revision-signature-service.js');
const module={exports:{}};new Function('module','exports',buildLegacyIncidentCandidates().policy)(module,module.exports);
const canUseLegacyFieldForm=module.exports.canUseLegacyFieldForm,denied={code:'permission-denied',message:'Daily safety signature is unavailable.'};
async function setup(){
  const f=fixture();let mode='enabled';f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  Object.assign(f.docs.get('users/auth-1'),{role:'foreman',accessLevel:'foreman'});f.docs.get('projects/project-1').foremanUids=['auth-1'];
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
  const options={...f.options,now:()=>1000,readActivationMode:()=>mode,canUseLegacyFieldForm};
  f.docs.set('projects/project-1/fieldForms/sheet-1',{formKey:'daily-safety-meeting',documentData:{notes:'Original',
    supervisor_signature:'Old supervisor',supervisor_date:'2026-10-31',signIns:[{printName:'Synthetic attendee',signature:'Old attendee'}]}});
  const author=createAuthor(options),base=await author.getBase({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
  const created=await author.createRevision({auth,data:{projectId:'project-1',parentId:'sheet-1',expectedParentFingerprint:base.parentFingerprint,
    changes:{notes:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}});
  const revisionPath='projects/project-1/fieldForms/'+created.revisionId;
  const body={projectId:'project-1',revisionId:created.revisionId,slotId:'supervisor',
    expectedRevisionFingerprint:f.docs.get(revisionPath).signoffRequirement.revisionFingerprint,signature:'Fresh supervisor signature',confirmed:true,
    correlationId:'signature-correlation-123',idempotencyKey:'signature-idempotency-123'};
  const request=()=>({auth,data:structuredClone(body)}),service=create(options);
  const signatures=()=>[...f.docs].filter(([p])=>/^dailySafetyRevision(?:Signatures|SignoffOperations|SignoffAudits)\//.test(p));
  return {...f,service,request,body,authRequest:auth,options,revisionPath,signatures,setMode:v=>mode=v};
}
test('authoring to fresh supervisor signature creates exact atomic receipt operation audit without changing either sheet',async()=>{
  const f=await setup(),original=structuredClone(f.docs.get('projects/project-1/fieldForms/sheet-1')),revision=structuredClone(f.docs.get(f.revisionPath));
  const result=await f.service.signRevision(f.request());assert.equal(result.status,'signature-recorded-awaiting-completion');
  assert.equal(f.signatures().length,3);assert.equal(f.counts().commits,2);
  const signature=f.docs.get('dailySafetyRevisionSignatures/'+result.signatureId);
  assert.equal(signature.actorUid,'auth-1');assert.equal(signature.signature,f.body.signature);assert.equal(signature.confirmed,true);
  assert.equal(signature.revisionFingerprint,f.body.expectedRevisionFingerprint);
  assert.equal(new Set(f.signatures().map(([,v])=>JSON.stringify(v.createdAt))).size,1);
  assert.deepEqual(f.docs.get('projects/project-1/fieldForms/sheet-1'),original);assert.deepEqual(f.docs.get(f.revisionPath),revision);
});
test('lost acknowledgement explicit read-only confirmation and exact replay produce zero additional signature writes',async()=>{
  const f=await setup(),r=f.request(),first=await f.service.signRevision(r),before=structuredClone(f.signatures());
  assert.deepEqual(await f.service.reconcileRevisionSignature(r),first);assert.deepEqual(await f.service.signRevision(r),first);
  assert.deepEqual(f.signatures(),before);assert.equal(f.counts().commits,2);
});
test('unresolved attendee signing and confirmation stay held with no new operation audit or success claim',async()=>{
  const f=await setup(),r=f.request();r.data.slotId='attendee:0';
  assert.deepEqual(await f.service.signRevision(r),{status:'held-unresolved-signer'});
  assert.deepEqual(await f.service.reconcileRevisionSignature(r),{status:'held-unresolved-signer'});
  assert.equal(f.signatures().length,0);assert.equal(f.counts().commits,1);
});
test('absent confirmation never creates or repairs a missing signature trio',async()=>{
  const f=await setup();await assert.rejects(f.service.reconcileRevisionSignature(f.request()),denied);
  assert.equal(f.signatures().length,0);assert.equal(f.counts().commits,1);
});
test('changed content fingerprint signature correlation or idempotency key refuses immutable slot replacement',async()=>{
  const f=await setup(),r=f.request();await f.service.signRevision(r);const before=structuredClone(f.signatures());
  for(const patch of [{expectedRevisionFingerprint:'0'.repeat(64)},{signature:'Changed signature'},
    {correlationId:'signature-correlation-other'},{idempotencyKey:'signature-idempotency-other'}]){
    await assert.rejects(f.service.signRevision({...r,data:{...r.data,...patch}}),denied);
  }
  assert.deepEqual(f.signatures(),before);assert.equal(f.counts().commits,2);
});
test('partial tampered unequal or pre-revision timestamp receipts deny without repair',async()=>{
  for(const mutate of [f=>f.docs.delete(f.signatures()[1][0]),f=>f.signatures()[0][1].actorUid='other',
    f=>f.signatures()[0][1].signature='Forged',f=>f.signatures()[1][1].createdAt.nanoseconds++,
    f=>{for(const [,row]of f.signatures())row.createdAt={seconds:99,nanoseconds:0};},f=>f.signatures()[2][1].event='other']){
    const f=await setup(),r=f.request();await f.service.signRevision(r);mutate(f);const before=structuredClone(f.signatures());
    await assert.rejects(f.service.reconcileRevisionSignature(r),denied);assert.deepEqual(f.signatures(),before);
  }
});
test('failure at each staged create rolls back all signature records while preserving authored revision',async()=>{
  for(const n of [1,2,3]){
    const f=await setup();f.failAt(n);await assert.rejects(f.service.signRevision(f.request()),denied);
    assert.equal(f.signatures().length,0);assert.equal(f.counts().commits,1);assert.equal(f.docs.get(f.revisionPath).state,'awaiting-fresh-signoff');
  }
});
test('current role project live revocation or original drift denies initial signing and committed replay',async()=>{
  for(const already of [false,true])for(const mutate of [f=>f.auth.disabled=true,f=>f.docs.get('projects/project-1').foremanUids=[],
    f=>Object.assign(f.docs.get('users/auth-1'),{role:'admin',accessLevel:'admin'}),f=>f.docs.get('projects/project-1/fieldForms/sheet-1').documentData.notes='Changed']){
    const f=await setup(),r=f.request();if(already)await f.service.signRevision(r);mutate(f);const before=structuredClone(f.signatures());
    await assert.rejects(f.service.signRevision(r),denied);assert.deepEqual(f.signatures(),before);
  }
});
test('transaction retry model reauthorizes and unchanged retry creates only one signature trio',async()=>{
  for(const mutate of [f=>f.auth.disabled=true,f=>f.setMode('disabled'),f=>f.docs.get('projects/project-1').foremanUids=[]]){
    const f=await setup();f.onCommit(()=>mutate(f));await assert.rejects(f.service.signRevision(f.request()),denied);
    assert.equal(f.signatures().length,0);assert.equal(f.counts().commits,1);
  }
  const f=await setup();f.onCommit(()=>{});await f.service.signRevision(f.request());assert.equal(f.signatures().length,3);assert.equal(f.counts().commits,2);
});
test('activation withdrawal at timestamp callback aborts staging; after commit remains uncertain and explicitly reconcilable',async()=>{
  const f=await setup(),service=create({...f.options,serverTimestamp:()=>{f.setMode('disabled');return {};}});
  await assert.rejects(service.signRevision(f.request()),denied);assert.equal(f.signatures().length,0);
  const g=await setup(),db=g.options.db,after=create({...g.options,db:{...db,runTransaction:async(...args)=>{const result=await db.runTransaction(...args);g.setMode('disabled');return result;}}});
  await assert.rejects(after.signRevision(g.request()),denied);assert.equal(g.signatures().length,3);
  g.setMode('enabled');assert.equal((await g.service.reconcileRevisionSignature(g.request())).status,'signature-recorded-awaiting-completion');
  assert.equal(g.counts().commits,2);
});
test('request snapshots confirmed content and rejects injected actor role context or getters with fixed errors',async()=>{
  const f=await setup(),r=f.request(),p=f.service.signRevision(r);r.data.signature='Mutated';const result=await p;
  assert.equal(f.docs.get('dailySafetyRevisionSignatures/'+result.signatureId).signature,f.body.signature);
  for(const patch of [{actorUid:'other'},{role:'foreman'},{slotBinding:{}},{confirmed:false},{signature:' '}]){
    await assert.rejects(f.service.signRevision({auth:f.authRequest,data:{...f.body,...patch}}),denied);
  }
  let reads=0;const data={...f.body};Object.defineProperty(data,'signature',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  await assert.rejects(f.service.signRevision({auth:f.authRequest,data}),denied);assert.equal(reads,0);
});
test('another currently assigned Foreman cannot overwrite an existing supervisor slot signature',async()=>{
  const f=await setup();await f.service.signRevision(f.request());const before=structuredClone(f.signatures());
  f.auth.uid='foreman-2';f.docs.set('users/foreman-2',{uid:'foreman-2',email:f.auth.email,accountState:'active',disabled:false,role:'foreman',accessLevel:'foreman'});
  f.docs.get('projects/project-1').foremanUids.push('foreman-2');
  const r=f.request();r.auth={uid:'foreman-2',token:{...f.authRequest.token}};
  await assert.rejects(f.service.signRevision(r),denied);assert.deepEqual(f.signatures(),before);assert.equal(f.counts().commits,2);
});
test('revoke during asynchronous signature receipt lookup is rechecked before staging or replay return',async()=>{
  for(const already of [false,true]){
    const f=await setup(),r=f.request();if(already)await f.service.signRevision(r);const before=structuredClone(f.signatures()),db=f.options.db;
    const service=create({...f.options,db:{...db,runTransaction:(callback,opts)=>db.runTransaction(tx=>callback({...tx,get:async ref=>{
      const snap=await tx.get(ref);if(ref.path?.startsWith('dailySafetyRevisionSignatures/'))f.auth.disabled=true;return snap;
    }}),opts)}});
    await assert.rejects(service.signRevision(r),denied);assert.deepEqual(f.signatures(),before);
    assert.equal(f.counts().commits,already?2:1);
  }
});
