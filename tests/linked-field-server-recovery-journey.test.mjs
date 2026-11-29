// NEW complete LOCAL composition with real pending/session/write/confirm/read
// source. All Auth/RPC/SDK/database ports synthetic: no browser/cloud evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {serverRecoveryClient as client} from './helpers/linked-field-server-recovery-client.mjs';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {createLinkedFieldPendingSdkPorts} from '../assets/js/linked-field-pending-sdk-ports.js';
import {createLinkedFieldServerPendingStorage} from '../assets/js/linked-field-server-pending-storage.js';
const PREP='prepareLinkedFieldPendingV1',GET='getLinkedFieldPendingV1',LIST='listLinkedFieldPendingV1',SUBMIT='submitLinkedEmployeeFieldFormV2',CONFIRM='reconcileLinkedEmployeeFieldSubmissionV1';
const gate=()=>Promise.withResolvers(),copy=structuredClone;
test('server-backed inspection journey rediscovers exact private request after fresh client, confirms without resubmission and displays authorized history',async()=>{
  const h=pendingFixture(),a=client(h),b=h.body(),legacy=[{kind:'dailyReport',held:true},{draft:true},{ownerless:true}],held=copy(legacy);
  assert.equal(a.calls.length,0);a.select(b.formType);assert.equal(a.calls.length,0);
  assert.deepEqual(await a.api.begin(b),{status:'needs-verification'});assert.equal(h.rows().length,2);assert.equal(h.f.targetRows().length,3);
  assert.equal(a.calls.filter(n=>n===SUBMIT).length,1);const rows=copy([...h.f.docs]);a.close();assert.equal(a.observers.size,0);
  const fresh=client(h);fresh.select(b.formType);assert.equal(fresh.calls.length,0);
  const page=await fresh.api.list();assert.equal(page.items.length,1);assert.ok(!JSON.stringify(page).includes('Synthetic inspector'));
  const entry=await fresh.api.open(page.items[0].pendingId);assert.deepEqual(entry.request,b);
  const confirmed=await fresh.api.confirm(entry.request);assert.equal(confirmed.status,'confirmed');assert.deepEqual([...h.f.docs],rows);
  assert.equal(fresh.calls.includes(SUBMIT),false);assert.equal(fresh.visible(),null);
  assert.equal((await fresh.history.load(confirmed.result.submissionId)).status,'loaded');assert.deepEqual(fresh.visible().documentData,b.boundedFormPayload);
  fresh.emit(null);assert.equal(fresh.visible(),null);assert.deepEqual([...h.f.docs],rows);assert.deepEqual(legacy,held);
});
test('the same actual server-backed path supports all seven accepted inspections with no automatic request or legacy conversion',async()=>{
  for(const type of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']){
    const h=pendingFixture(),a=client(h),b=h.body(type);a.select(type);assert.equal(a.calls.length,0);
    assert.equal((await a.api.begin(b)).status,'needs-verification');a.close();
    const fresh=client(h);fresh.select(type);const saved=await fresh.api.open((await fresh.api.list()).items[0].pendingId);
    assert.equal((await fresh.api.confirm(saved.request)).status,'confirmed');assert.equal(fresh.calls.includes(SUBMIT),false);
    assert.equal(h.f.counts().commits,2);assert.equal(h.rows().length,2);assert.equal(h.f.targetRows().length,3);
  }
});
test('lost preparation acknowledgement preserves server pending data but does not submit or treat absent submission as success',async()=>{
  const h=pendingFixture(),b=h.body(),a=client(h,{lostPrepareAck:true});a.select(b.formType);
  assert.deepEqual(await a.api.begin(b),{status:'needs-verification'});assert.equal(a.calls.includes(SUBMIT),false);
  const rows=copy([...h.f.docs]);a.close();const fresh=client(h);fresh.select(b.formType);
  const saved=await fresh.api.open((await fresh.api.list()).items[0].pendingId);
  assert.deepEqual(await fresh.api.begin(saved.request),{status:'needs-verification'});
  assert.deepEqual(await fresh.api.confirm(saved.request),{status:'needs-verification'});assert.deepEqual([...h.f.docs],rows);
  assert.equal(fresh.calls.includes(SUBMIT),false);assert.equal(h.f.targetRows().length,0);
});
test('two independent workspaces racing one stable operation use server atomic creation and submit only once',async()=>{
  const h=pendingFixture(),a=client(h,{lostSubmitAck:false}),b=client(h,{lostSubmitAck:false}),body=h.body();a.select(body.formType);b.select(body.formType);
  const results=await Promise.all([a.api.begin(body),b.api.begin(copy(body))]);
  assert.deepEqual(results.map(r=>r.status).sort(),['acknowledged','needs-verification']);
  assert.equal([...a.calls,...b.calls].filter(n=>n===SUBMIT).length,1);assert.equal(h.f.counts().commits,2);
});
test('late saved-request replies across Auth A-B-A project/close transitions cannot restore private payload or dispatch a submission',async()=>{
  for(const route of [LIST,GET,PREP]){
    const h=pendingFixture(),body=h.body();await h.invoke(PREP,body);const entered=gate(),release=gate();
    // Use a different key for PREP, ensuring the delayed operation is the new create.
    const c=client(h,{intercept:async(name,reply)=>{if(name===route){entered.resolve();await release.promise;}return reply;}});c.select(body.formType);
    const work=route===LIST?c.api.list():route===GET?c.api.open(h.id('auth-1',body.idempotencyKey)):c.api.begin({...body,idempotencyKey:'new-operation-123'});
    await entered.promise;c.emit({uid:'auth-2'});c.emit({uid:'auth-1'});c.select(body.formType);
    if(route===GET)c.close();const rows=copy([...h.f.docs]);release.resolve();
    if(route===PREP)assert.deepEqual(await work,{status:'ignored'});else await assert.rejects(work,/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);
    assert.equal(c.calls.includes(SUBMIT),false);assert.equal(c.visible(),null);assert.deepEqual([...h.f.docs],rows);
  }
});
test('revoked owner access and a separately linked same-project peer cannot use saved IDs as private-payload capabilities',async()=>{
  const h=pendingFixture(),body=h.body();h.addPeer();const a=client(h);a.select(body.formType);await a.api.begin(body);
  const id=h.id('auth-1',body.idempotencyKey),peer=client(h,{uid:'auth-2'});peer.select(body.formType);
  assert.deepEqual(await peer.api.list(),{items:[],nextAfter:null});await assert.rejects(peer.api.open(id),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);
  h.f.auth.disabled=true;await assert.rejects(a.api.list(),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);
  assert.deepEqual(await a.api.confirm(body),{status:'needs-verification'});assert.equal(a.calls.filter(n=>n===SUBMIT).length,1);
});
test('explicit history refresh clears prior content when current server access is revoked without a browser Auth event',async()=>{
  for(const change of ['disabled','membership','profile']){
    const h=pendingFixture(),body=h.body(),a=client(h);a.select(body.formType);await a.api.begin(body);
    const saved=await a.api.open((await a.api.list()).items[0].pendingId),confirmed=await a.api.confirm(saved.request);
    assert.equal(confirmed.status,'confirmed');const id=confirmed.result.submissionId;
    assert.equal((await a.history.load(id)).status,'loaded');assert.ok(a.visible());
    const project=h.f.docs.get('projects/project-1'),profile=h.f.docs.get('users/auth-1');
    const before={disabled:h.f.auth.disabled,members:[...project.memberUids],state:profile.accountState};
    if(change==='disabled')h.f.auth.disabled=true;
    if(change==='membership')project.memberUids=project.memberUids.filter(uid=>uid!=='auth-1');
    if(change==='profile')profile.accountState='disabled';
    const rows=copy([...h.f.docs]),submits=a.calls.filter(name=>name===SUBMIT).length;
    const refresh=a.history.load(id);assert.equal(a.visible(),null);
    assert.deepEqual(await refresh,{status:'denied'});assert.equal(a.visible(),null);
    assert.equal(a.auth.currentUser.uid,'auth-1');assert.deepEqual([...h.f.docs],rows);
    assert.deepEqual(await a.api.confirm(saved.request),{status:'needs-verification'});
    assert.equal(a.calls.filter(name=>name===SUBMIT).length,submits);assert.deepEqual([...h.f.docs],rows);
    h.f.auth.disabled=before.disabled;project.memberUids=before.members;profile.accountState=before.state;
    assert.equal(a.visible(),null); // Restoring access is not an automatic refresh or render.
    assert.equal((await a.history.load(id)).status,'loaded');a.close();assert.equal(a.visible(),null);
    assert.equal(a.observers.size,0);
  }
});

test('corrupt or overbroad server replies fail fixed without implicit resubmission or browser private storage',async()=>{
  for(const corrupt of [reply=>({...reply,privatePayload:'PRIVATE'}),()=>({pending:{version:'canonical-inspection-pending-v1',actorUid:'auth-2',request:{}}})]){
    const h=pendingFixture(),b=h.body();await h.invoke(PREP,b);const c=client(h,{intercept:async(name,reply)=>name===GET?corrupt(reply):reply});c.select(b.formType);
    await assert.rejects(c.api.open(h.id('auth-1',b.idempotencyKey)),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);assert.equal(c.calls.includes(SUBMIT),false);
  }
  for(const p of ['assets/js/linked-field-server-pending-storage.js','assets/js/linked-field-server-recovery-workspace.js','assets/js/linked-field-pending-sdk-ports.js'])
    assert.doesNotMatch(fs.readFileSync(p,'utf8'),/localStorage|indexedDB|setItem|removeItem|addDoc|fetch\(|console\./);
});
test('pending SDK routes stay Staging-only and constructors/selection never make an RPC or fall back after activation loss',async()=>{
  for(const [project,mode] of [['pal-safety-hub','enabled'],['pal-safety-hub-staging','disabled']]){
    let providers=0;assert.throws(()=>createLinkedFieldPendingSdkPorts({app:{options:{projectId:project}},readActivationMode:()=>mode,
      getFunctions:()=>{providers++;return{};},httpsCallable:()=>{providers++;}}),/^Error: FIELD_PENDING_TRANSPORT_UNAVAILABLE$/);assert.equal(providers,0);
  }
  const h=pendingFixture(),c=client(h);assert.equal(c.calls.length,0);c.select(h.body().formType);assert.equal(c.calls.length,0);
  assert.equal(c.disable(),true);assert.equal(c.observers.size,0);assert.deepEqual(await c.api.begin(h.body()),{status:'denied'});
  await assert.rejects(c.api.list(),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);assert.equal(c.calls.length,0);
});
test('storage construction errors and reply-validation reentry stay fixed and cannot acknowledge a retired selection',async()=>{
  const h=pendingFixture(),auth={currentUser:{uid:'auth-1'}};let store,creates=0;
  const options={auth,onAuthStateChanged:(_a,next)=>{next(auth.currentUser);return()=>{};},readActivationMode:()=> 'enabled',callables:{
    [PREP]:async()=>{creates++;return {data:new Proxy({status:'pending-created'},{ownKeys:target=>{store.selectInspection(null);return Reflect.ownKeys(target);}})};},
    [GET]:async()=>({data:{pending:null}}),[LIST]:async()=>({data:{items:[],nextAfter:null}})}};
  assert.throws(()=>createLinkedFieldServerPendingStorage({...options,readActivationMode:()=>{throw Error('PRIVATE activation');}}),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);
  store=createLinkedFieldServerPendingStorage(options);assert.equal(store.selectInspection({projectId:'project-1',formType:'harness-checklist'}),true);
  await assert.rejects(store.createPending({version:'canonical-inspection-pending-v1',actorUid:'auth-1',request:h.body()}),/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);
  assert.equal(creates,1);assert.equal(store.close(),true);
});

test('absent pending response decoding cannot return accepted absence after envelope or inner reply callbacks retire the selection',async()=>{
  for(const action of ['open','readPending'])for(const boundary of ['envelope','prototype','keys','descriptor']){
    const h=pendingFixture(),auth={currentUser:{uid:'auth-1'}};let store,calls=0;
    const retire=()=>store.selectInspection(null);
    const options={auth,onAuthStateChanged:(_a,next)=>{next(auth.currentUser);return()=>{};},readActivationMode:()=> 'enabled',callables:{
      [PREP]:async()=>{throw Error('UNEXPECTED_CREATE');},[LIST]:async()=>{throw Error('UNEXPECTED_LIST');},
      [GET]:async()=>{
        calls++;const pending={pending:null};
        if(boundary==='envelope')return new Proxy({data:pending},{ownKeys:t=>{retire();return Reflect.ownKeys(t);}});
        const trap=boundary==='prototype'?{getPrototypeOf:t=>{retire();return Reflect.getPrototypeOf(t);}}:
          boundary==='keys'?{ownKeys:t=>{retire();return Reflect.ownKeys(t);}}:
          {getOwnPropertyDescriptor:(t,k)=>{retire();return Reflect.getOwnPropertyDescriptor(t,k);}};
        return {data:new Proxy(pending,trap)};
      }}};
    store=createLinkedFieldServerPendingStorage(options);const b=h.body();
    assert.equal(store.selectInspection({projectId:b.projectId,formType:b.formType}),true);
    const work=action==='open'?store.open(h.id('auth-1',b.idempotencyKey)):
      store.readPending({actorUid:'auth-1',projectId:b.projectId,idempotencyKey:b.idempotencyKey});
    await assert.rejects(work,/^Error: FIELD_PENDING_STORAGE_UNAVAILABLE$/);assert.equal(calls,1);assert.equal(store.close(),true);
  }
});
