// Actual local services/transport, synthetic transaction/Auth/timestamp ports.
// No SDK, HTTP server, browser, registry, emulator or cloud execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {completionCurrentFixture as fixture,dailyCompletionRouteNames as names} from './helpers/daily-safety-completion-current-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyCompletionCallableCandidate:create}=require('../functions/daily-safety-completion-callable-candidate');
const read=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8');
test('exact ten-route inactive transport uses only request-bound V2 signatures and preserves original V1',()=>{
  const f=fixture();assert.deepEqual(Object.keys(f.routes),names);assert.ok(Object.isFrozen(f.routes));
  for(const config of f.configurations)assert.deepEqual(config,{region:'us-central1',timeoutSeconds:30,memory:'256MiB',
    minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:f.options.serviceAccount});
  const v1=read('functions/daily-safety-revision-signature-service.js'),v2=read('functions/daily-safety-revision-signature-v2-service.js');
  assert.equal(v2,v1.replace("VERSION='daily-safety-revision-signature-v1'","VERSION='daily-safety-revision-signature-v2'")
    .replace('operation:{...common,result},','operation:{...common,request:r,result},')
    .replace('gate();return result;','gate();await bound.authApi.getUser(bound.auth.uid);gate();return result;'));
  for(const patch of [{serviceAccount:'default'},{routes:{bad:'signRevision'}},{createService:()=>({})},{canUseLegacyFieldForm:true}])
    assert.throws(()=>create({...f.options,...patch}),/DAILY_COMPLETION_CALLABLE_CONFIGURATION_DENIED/);
  for(const name of ['functions/index.js','functions-employee-link/index.js','index.html','projects.html'])
    assert.doesNotMatch(read(name),/daily-safety-completion-callable-candidate|finalizeDailySafetyRevisionV1/);
});
test('anonymous and disabled calls do not inspect body or backend, and errors never expose provider details',async()=>{
  const f=fixture();let touched=0;
  const backend=new Proxy({},{get(){touched++;throw Error('private backend token');}});
  const options={...f.options,db:backend,authApi:backend,readActivationMode:()=> 'disabled'};
  const routes=create(options),request={auth:{uid:'server-uid'}};
  Object.defineProperty(request,'data',{enumerable:true,get(){touched++;throw Error('private body');}});
  for(const fn of Object.values(routes)){
    await assert.rejects(fn({data:{auth:{uid:'forged'}}}),{code:'unauthenticated',message:'Authentication required.'});
    await assert.rejects(fn(request),{code:'failed-precondition',message:'Employee-link state is not eligible.'});
  }
  assert.equal(touched,0);
  const hostile=create({...options,readActivationMode(){throw Object.defineProperty({},'code',{get(){throw Error('private error');}});}});
  await assert.rejects(hostile[names[0]](request),{code:'internal',message:'Employee-link operation failed.'});
  assert.equal(touched,0);
});
test('actual authoring assignment V2 signoff and completion compose through nine callables without changing signed originals',async()=>{
  const f=fixture(),original=structuredClone(f.model.docs.get(f.f.parentPath));await f.prepare();
  assert.equal(f.writes(),14);
  const result=await f.service.finalizeRevision(f.request());assert.equal(result.status,'revision-completed');
  assert.equal(f.writes(),17);assert.deepEqual(await f.service.reconcileRevisionCompletion(f.request()),result);assert.equal(f.writes(),17);
  assert.deepEqual(f.model.docs.get(f.f.parentPath),original);
  const signatures=[...f.model.docs].filter(([p])=>p.startsWith('dailySafetyRevisionSignatures/'));
  assert.equal(signatures.length,2);assert.ok(signatures.every(([,r])=>r.schemaVersion==='daily-safety-revision-signature-v2'));
  assert.equal(f.model.docs.get(f.f.groups[0][0]).state,'awaiting-fresh-signoff');
});
test('lost completion acknowledgement is retained and explicit fresh-callable confirmation does not resend',async()=>{
  const f=fixture();await f.prepare();let lost=false;
  f.onSettled(count=>{if(count===3&&!lost){lost=true;throw Error('private lost ACK');}});
  await assert.rejects(f.service.finalizeRevision(f.request()),{code:'permission-denied',message:'Employee-link action denied.'});
  assert.equal(f.writes(),17);f.onSettled(null);
  const fresh=create(f.options);assert.equal((await fresh.reconcileDailySafetyRevisionCompletionV1(f.request())).status,'revision-completed');
  assert.equal(f.writes(),17);
  f.setMode('disabled');await assert.rejects(fresh.reconcileDailySafetyRevisionCompletionV1(f.request()),{code:'failed-precondition'});
  assert.equal(f.writes(),17);
});
test('wrong actor project and revoked sessions remain denied at the actual service boundary without completion writes',async()=>{
  const f=fixture();await f.prepare();
  for(const request of [{...f.request(),auth:f.f.auth(f.f.attendee)},
    {...f.request(),data:{...f.request().data,projectId:'other-project'}},
    {...f.request(),data:{...f.request().data,actorUid:f.f.author}}]){
    await assert.rejects(f.service.finalizeRevision(request),{code:'permission-denied'});assert.equal(f.writes(),14);
  }
  f.f.auths.get(f.f.author).tokensValidAfterTime=new Date(1100000).toISOString();
  await assert.rejects(f.service.finalizeRevision(f.request()),{code:'permission-denied'});assert.equal(f.writes(),14);
});
test('own signoff view returns exact detached unsigned revision only to its currently authorized signer',async()=>{
  const f=fixture();await f.prepare();const before=structuredClone([...f.model.docs]);
  for(const [uid,slotId]of [[f.f.author,'supervisor'],[f.f.attendee,'attendee:0']]){
    const view=await f.service.getMySignoff({auth:f.f.auth(uid),data:{projectId:f.f.project,revisionId:f.f.revisionId,slotId}});
    assert.deepEqual(Object.keys(view),['status','projectId','revisionId','slotId','revisionFingerprint','formKey','documentData']);
    assert.equal(view.status,'ready-for-signoff');assert.equal(view.slotId,slotId);
    assert.equal(view.revisionFingerprint,f.request().data.expectedRevisionFingerprint);assert.equal(view.documentData.notes,'Revised synthetic sheet');
    assert.equal(view.documentData.supervisor_signature,'');assert.ok(view.documentData.signIns.every(row=>row.signature===''));
    assert.ok(Object.isFrozen(view)&&Object.isFrozen(view.documentData)&&Object.isFrozen(view.documentData.signIns[0]));
    assert.throws(()=>{view.documentData.notes='changed';},TypeError);
  }
  assert.equal(f.writes(),14);assert.deepEqual([...f.model.docs],before);
});
test('unresolved signer receives only held status; wrong slot account project and caller content never authorize a view',async()=>{
  const f=fixture();await f.service.createRevision({auth:f.f.auth(f.f.author),data:f.f.request});
  const data={projectId:f.f.project,revisionId:f.f.revisionId,slotId:'attendee:0'},auth=f.f.auth(f.f.attendee);
  assert.deepEqual(await f.service.getMySignoff({auth,data}),{status:'held-unresolved-signer'});
  assert.deepEqual(await f.service.getMySignoff({auth:f.f.auth(f.f.author),data}),{status:'held-unresolved-signer'});
  for(const request of [{auth,data:{...data,slotId:'supervisor'}},
    {auth,data:{...data,projectId:'other-project'}},{auth,data:{...data,documentData:{notes:'caller revision'}}}])
    await assert.rejects(f.service.getMySignoff(request),{code:'permission-denied'});
  assert.equal(f.writes(),3);
  await f.prepare();
  await assert.rejects(f.service.getMySignoff({auth:f.f.auth(f.f.author),data}),{code:'permission-denied'});
  assert.equal(f.writes(),14);
});
test('own signoff view fails closed on current eligibility loss during reads and activation loss after transaction settlement',async()=>{
  const f=fixture();await f.prepare();const data={projectId:f.f.project,revisionId:f.f.revisionId,slotId:'supervisor'},auth=f.f.auth(f.f.author);
  const original=f.options.authApi.getUser;let reads=0;
  const routes=create({...f.options,authApi:{getUser:async uid=>{
    if(++reads===4)f.f.auths.get(f.f.author).disabled=true;return original(uid);
  }}});
  await assert.rejects(routes.getMyDailySafetySignoffV1({auth,data}),{code:'permission-denied'});assert.ok(reads>=4);
  f.f.auths.get(f.f.author).disabled=false;
  f.onSettled(count=>{assert.equal(count,0);f.setMode('disabled');});
  await assert.rejects(f.service.getMySignoff({auth,data}),{code:'permission-denied'});assert.equal(f.writes(),14);
});
