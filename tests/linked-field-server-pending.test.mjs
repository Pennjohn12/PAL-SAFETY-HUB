// Actual NEW inactive transaction/session/candidate, synthetic ports ONLY.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
const PREP='prepareLinkedFieldPendingV1',GET='getLinkedFieldPendingV1',LIST='listLinkedFieldPendingV1',copy=structuredClone;
const denied=p=>assert.rejects(p,e=>e.code==='permission-denied'&&e.message==='Employee-link action denied.');
const select=(h,b)=>({projectId:b.projectId,formType:b.formType,pendingId:h.id('auth-1',b.idempotencyKey)});
test('seven ordinary inspections are atomically prepared with audit and exact readback, not submitted or overwritten',async()=>{
  for(const type of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']){
    const h=pendingFixture(),b=h.body(type);assert.deepEqual(await h.invoke(GET,select(h,b)),{pending:null});
    assert.deepEqual(await h.invoke(PREP,b),{status:'pending-created'});assert.equal(h.rows().length,2);assert.equal(h.f.targetRows().length,0);
    const before=h.rows(),read=await h.invoke(GET,select(h,b));assert.equal(read.pending.actorUid,'auth-1');assert.deepEqual(read.pending.request,b);
    assert.deepEqual(await h.invoke(PREP,b),{status:'already-pending'});assert.deepEqual(h.rows(),before);assert.equal(h.f.counts().commits,1);
  }
});
test('atomic failure or lost prepare acknowledgement preserves evidence and no route repairs a partial pair',async()=>{
  const h=pendingFixture(),b=h.body();h.f.failAt(2);await denied(h.invoke(PREP,b));assert.equal(h.rows().length,0);
  h.f.failAt(0);await assert.rejects((async()=>{await h.invoke(PREP,b);throw Error('SIMULATED_LOST_ACK');})(),/SIMULATED_LOST_ACK/);
  const before=h.rows();assert.deepEqual(await h.invoke(PREP,b),{status:'already-pending'});assert.deepEqual(h.rows(),before);
  const missing='employeeFieldPendingAudits/'+h.id('auth-1',b.idempotencyKey);h.f.docs.delete(missing);const partial=h.rows();
  await denied(h.invoke(GET,select(h,b)));await denied(h.invoke(PREP,b));assert.deepEqual(h.rows(),partial);
});
test('same-key concurrent prepares commit one pair and conflicting payload correlation project or trusted intent cannot replace it',async()=>{
  const h=pendingFixture(),b=h.body();
  assert.deepEqual((await Promise.all([h.invoke(PREP,b),h.invoke(PREP,copy(b))])).map(r=>r.status).sort(),['already-pending','pending-created']);
  const before=h.rows();
  for(const changed of [{...b,boundedFormPayload:{...b.boundedFormPayload,inspector_name:'Changed'}},{...b,correlationId:'different-correlation-123'},
    {...b,intent:'draft'},{...b,actorUid:'auth-2'},{...b,projectId:'other-project'}])await denied(h.invoke(PREP,changed));
  assert.deepEqual(h.rows(),before);assert.equal(h.f.counts().commits,1);
});
test('current exact-owner authorization protects reads empty pages and absence; Office/Admin flags and guessed IDs grant nothing',async()=>{
  const h=pendingFixture(),b=h.body(),peer=h.addPeer();await h.invoke(PREP,b);const before=h.rows();
  await denied(h.invoke(GET,select(h,b),peer));
  assert.deepEqual(await h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:null},peer),{items:[],nextAfter:null});
  h.f.docs.get('users/auth-2').role='Admin';await denied(h.invoke(GET,select(h,b),peer));
  h.f.docs.get('projects/project-1').memberUids=[];
  await denied(h.invoke(GET,{...select(h,b),pendingId:'p_'+'0'.repeat(64)}));await denied(h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:null}));
  assert.deepEqual(h.rows(),before);
});
test('bounded own-project/form metadata listing uses explicit document-ID cursor and never returns payload or private identity',async()=>{
  const h=pendingFixture(),b=h.body();
  for(let i=0;i<21;i++)await h.invoke(PREP,{...b,idempotencyKey:'pending-operation-'+String(i).padStart(3,'0')});
  const page=await h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:null});assert.equal(page.items.length,20);
  assert.equal(page.nextAfter,page.items.at(-1).pendingId);assert.ok(!JSON.stringify(page).includes('Synthetic inspector'));
  for(const row of page.items)assert.deepEqual(Object.keys(row),['pendingId','formType','createdAt']);
  const next=await h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:page.nextAfter});assert.equal(next.items.length,1);assert.equal(next.nextAfter,null);
  assert.equal(new Set([...page.items,...next.items].map(r=>r.pendingId)).size,21);
  for(const extra of ['actorUid','limit','role','order'])await denied(h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:null,[extra]:'forged'}));
});
test('corrupt pending row audit timestamp binding or payload fails the whole get/list and never repairs or skips it',async()=>{
  for(const change of [h=>{h.f.docs.get(h.rows()[0][0]).extra=true;},h=>{h.f.docs.get(h.rows()[1][0]).createdAt.nanoseconds++;},
    h=>{h.f.docs.get(h.rows()[0][0]).binding.linkVersion++;},h=>{h.f.docs.get(h.rows()[0][0]).request.boundedFormPayload.inspector_name='Changed';}]){
    const h=pendingFixture(),b=h.body();await h.invoke(PREP,b);change(h);const before=h.rows();
    await denied(h.invoke(GET,select(h,b)));await denied(h.invoke(LIST,{projectId:b.projectId,formType:b.formType,after:null}));assert.deepEqual(h.rows(),before);
  }
});
test('disabled anonymous expired revoked or retry-invalidated sessions deny without state creation or private error disclosure',async()=>{
  const h=pendingFixture(),b=h.body();let touches=0;const request={auth:h.auth('auth-1')};Object.defineProperty(request,'data',{get(){touches++;throw Error('PRIVATE');}});
  h.mode('disabled');await assert.rejects(h.routes[PREP](request),e=>e.code==='failed-precondition');assert.equal(touches,0);
  await assert.rejects(h.routes[PREP]({}),e=>e.code==='unauthenticated');h.mode('enabled');
  h.clock(1300);await denied(h.invoke(PREP,b));h.clock(1000);h.f.auth.tokensValidAfterTime=new Date(999000).toISOString();await denied(h.invoke(PREP,b));
  h.f.auth.tokensValidAfterTime=new Date(900000).toISOString();h.f.onCommit(()=>{h.f.auth.disabled=true;});await denied(h.invoke(PREP,b));
  assert.equal(h.rows().length,0);assert.equal(h.f.targetRows().length,0);
});
test('unsupported drafts incidents legacy rows and incomplete inspections have no pending write or migration path',async()=>{
  const h=pendingFixture(),b=h.body(),legacy=[{kind:'dailyReport'},{draft:true},{ownerless:true}],before=copy(legacy);
  for(const input of [...legacy,{...b,intent:'draft'},{...b,formType:'incident-report',boundedFormPayload:{incident_description:'Synthetic'}},
    {...b,boundedFormPayload:{date:'2026-10-28'}}])await denied(h.invoke(PREP,input));
  assert.deepEqual(legacy,before);assert.equal(h.rows().length,0);
  for(const p of ['functions/index.js','functions-employee-link/index.js'])assert.ok(!fs.readFileSync(p,'utf8').includes('linked-field-pending-'));
  for(const p of ['functions/linked-field-pending-transaction.js','functions/linked-field-pending-session.js','functions/linked-field-pending-callable-candidate.js'])
    assert.doesNotMatch(fs.readFileSync(p,'utf8'),/\.delete\(|\.set\(|(?:tx|db|transaction)\.update\(|console\.|fetch\(|https?:\/\//);
});
test('an arbitrary thrown error with hostile error descriptors cannot escape fixed callable error mapping',async()=>{
  const h=pendingFixture(),require=createRequire(import.meta.url);
  h.options.readActivationMode=()=>{throw new Proxy({},{getOwnPropertyDescriptor(){throw Error('PRIVATE provider error');}});};
  const {createLinkedFieldPendingCallableCandidate}=require('../functions/linked-field-pending-callable-candidate');
  const route=createLinkedFieldPendingCallableCandidate(h.options)[PREP];let reads=0;
  const request={auth:h.auth('auth-1')};Object.defineProperty(request,'data',{enumerable:true,get(){reads++;throw Error('PRIVATE body');}});
  await denied(route(request));assert.equal(reads,0);assert.equal(h.rows().length,0);
});
test('activation removed during current-facts lookup aborts pending creation before the staged pair commits',async()=>{
  const h=pendingFixture(),require=createRequire(import.meta.url),get=h.options.authApi.getUser;
  h.options.authApi={getUser:async uid=>{const user=await get(uid);h.mode('disabled');return user;}};
  const {createLinkedFieldPendingCallableCandidate}=require('../functions/linked-field-pending-callable-candidate');
  const route=createLinkedFieldPendingCallableCandidate(h.options)[PREP];
  await denied(route({auth:h.auth('auth-1'),data:h.body()}));assert.equal(h.rows().length,0);assert.equal(h.f.counts().commits,0);
});
