// NEW inactive routing/lifecycle composition. Synthetic Auth/RPC/persistence,
// actual LOCAL server policies. No SDK/browser/HTTP/Firestore qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {createLinkedFieldSubmissionSdkPorts as sdk} from '../assets/js/linked-field-submission-sdk-ports.js';
import {createLinkedFieldSubmissionAuthBoundary as boundary} from '../assets/js/linked-field-submission-auth-boundary.js';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {dispatchLatch} from './helpers/linked-field-dispatch-latch.mjs';
const require=createRequire(import.meta.url),{reviewInspection}=require('../functions/linked-field-completion-policy');
const catalog=require('../functions/linked-field-form-catalog.json');
const submitName='submitLinkedEmployeeFieldFormV2',confirmName='reconcileLinkedEmployeeFieldSubmissionV1';
const copy=structuredClone,hash=v=>createHash('sha256').update(v).digest('hex');
const makeBody=()=>{
  const f=fixture(),payload={date:'2026-10-27',inspector_name:'Synthetic Inspector'};
  for(const [key,rule] of Object.entries(catalog.forms['harness-checklist']))if(rule.kind==='radio')payload[key]=rule.values.find(v=>v!=='');
  return {...f.body,boundedFormPayload:payload};
};
const answer=body=>({data:{status:'completed',correlationId:body.correlationId,
  submissionId:'s_'+hash(JSON.stringify(['linked-field-submission-v1','operation','auth-1',body.idempotencyKey]))}});
function harness({immediate=true,handlers={},pending=new Map()}={}){
  const latch=dispatchLatch();
  const auth={currentUser:immediate?{uid:'auth-1'}:null},app={options:{projectId:'pal-safety-hub-staging'}},functions={};
  const calls=[],bindings=[],counts={functions:0,read:0,create:0,subscribe:0,unsubscribe:0};
  let mode='enabled',next,error,readHook=()=>{};
  const key=k=>JSON.stringify([k.actorUid,k.projectId??k.request.projectId,k.idempotencyKey??k.request.idempotencyKey]);
  const sdkOptions={app,readActivationMode:()=>mode,getFunctions:(a,region)=>{
    assert.equal(a,app);assert.equal(region,'us-central1');counts.functions++;return functions;
  },httpsCallable:(f,name)=>{
    assert.equal(f,functions);bindings.push(name);return async body=>{calls.push({name,body});latch.signal();return handlers[name]?handlers[name](body):answer(body);};
  }};
  const callables=sdk(sdkOptions);
  const options={auth,callables,readActivationMode:()=>mode,onAuthStateChanged:(actual,n,e)=>{
    assert.equal(actual,auth);counts.subscribe++;next=n;error=e;if(immediate)n(auth.currentUser);return ()=>{counts.unsubscribe++;};
  },readPending:k=>{counts.read++;readHook();return copy(pending.get(key(k))??null);},
  createPending:e=>{counts.create++;if(pending.has(key(e)))return false;pending.set(key(e),copy(e));return true;}};
  const api=boundary(options);
  return {api,auth,app,calls,bindings,counts,pending,options,sdkOptions,waitDispatch:latch.wait,
    emit:user=>{auth.currentUser=user;next(user);},late:()=>next,observerError:()=>error(Error('PRIVATE auth error')),
    setMode:value=>{mode=value;},setReadHook:fn=>{readHook=fn;}};
}
test('inactive SDK ports refuse disabled unknown or malformed configuration before any provider construction',()=>{
  for(const [mode,project] of [['disabled','pal-safety-hub-staging'],['enabled','pal-safety-hub'],['enabled','demo-unknown']]){
    let providers=0;assert.throws(()=>sdk({app:{options:{projectId:project}},readActivationMode:()=>mode,
      getFunctions:()=>{providers++;},httpsCallable:()=>{providers++;}}),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);
    assert.equal(providers,0);
  }
  let getter=0;assert.throws(()=>sdk({get app(){getter++;return{};},readActivationMode:()=>{throw Error('PRIVATE');},getFunctions(){},httpsCallable(){}}),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);
  assert.equal(getter,0);
});
test('literal two-route Staging binding makes no request at construction and preserves response envelopes without fallback',async()=>{
  const h=harness();assert.deepEqual(h.bindings,[submitName,confirmName]);assert.deepEqual(Object.keys(h.options.callables),[submitName,confirmName]);
  assert.equal(h.counts.functions,1);assert.equal(h.calls.length,0);assert.equal(h.counts.create+h.counts.read,0);
  const body=Object.freeze(makeBody());for(const name of [submitName,confirmName]){
    assert.deepEqual(await h.options.callables[name](body),answer(body));assert.equal(h.calls.at(-1).body,body);
  }
  assert.equal(h.calls.length,2);assert.ok(Object.isFrozen(h.options.callables));
  const history=fs.readFileSync('assets/js/linked-field-history-sdk-ports.js','utf8');assert.ok(!history.includes(confirmName));
});
test('routing rechecks activation and project after provider callbacks and suppresses private provider errors without retry',async()=>{
  let mode='enabled',providers=0;
  assert.throws(()=>sdk({app:{options:{projectId:'pal-safety-hub-staging'}},readActivationMode:()=>mode,
    getFunctions:()=>{providers++;mode='disabled';return{};},httpsCallable:()=>{providers++;}}),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);
  assert.equal(providers,1);
  const h=harness({handlers:{[submitName]:()=>{throw Error('PRIVATE SDK token');}}});
  await assert.rejects(h.options.callables[submitName](makeBody()),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);assert.equal(h.calls.length,1);
  h.app.options.projectId='pal-safety-hub';await assert.rejects(h.options.callables[confirmName](makeBody()),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);assert.equal(h.calls.length,1);
});
test('a configuration getter cannot disable activation and still construct a provider',()=>{
  let mode='enabled',providers=0;
  assert.throws(()=>sdk({app:{get options(){mode='disabled';return{projectId:'pal-safety-hub-staging'};}},readActivationMode:()=>mode,
    getFunctions:()=>{providers++;return{};},httpsCallable:()=>{providers++;}}),/^Error: FIELD_SUBMISSION_TRANSPORT_UNAVAILABLE$/);
  assert.equal(providers,0);
});
test('observed Auth and explicit exact project are required before persistence or dispatch; neither observer nor selection auto-submits',async()=>{
  const h=harness({immediate:false}),body=makeBody();h.auth.currentUser={uid:'auth-1',role:'Admin'};
  assert.equal((await h.api.begin(body)).status,'denied');assert.equal(h.calls.length,0);assert.equal(h.counts.read,0);
  h.emit(h.auth.currentUser);assert.equal(h.api.selectProject('../project-1'),false);
  assert.equal((await h.api.begin(body)).status,'denied');assert.equal(h.api.selectProject('project-1'),true);
  assert.equal(h.calls.length,0);assert.equal(h.counts.create,0);
  assert.equal((await h.api.begin({...body,projectId:'project-2'})).status,'denied');assert.equal(h.calls.length,0);
  assert.equal((await h.api.begin(body)).status,'acknowledged');assert.equal(h.calls.length,1);assert.equal(h.pending.size,1);
});
test('fresh composed client confirms lost acknowledgement through actual server policies with zero new writes and no automatic resend',async()=>{
  const f=fixture(),server=f.make(reviewInspection),body=makeBody(),pending=new Map();
  const h=harness({pending,handlers:{[submitName]:async b=>{await server.submit(b,'auth-1','final');throw Error('PRIVATE lost response');}}});
  h.api.selectProject('project-1');assert.deepEqual(await h.api.begin(body),{status:'needs-verification'});
  assert.equal(f.counts().commits,1);const before=copy(f.targetRows()),stored=copy(pending);
  h.api.close();assert.equal(h.counts.unsubscribe,1);
  const fresh=harness({pending,handlers:{[confirmName]:async b=>({data:await server.reconcile(b,'auth-1','final')})}});
  assert.equal(fresh.calls.length,0);fresh.api.selectProject('project-1');assert.equal(fresh.calls.length,0);
  assert.equal((await fresh.api.confirm(body)).status,'confirmed');assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,1);
  assert.deepEqual(pending,stored);assert.deepEqual(fresh.calls.map(c=>c.name),[confirmName]);
  assert.deepEqual(await fresh.api.begin(body),{status:'needs-verification'});assert.equal(fresh.calls.length,1);
});
test('Auth A-to-B-to-A callbacks invalidate an old response and require fresh selection without automatic requests',async()=>{
  let resolve;const h=harness({handlers:{[submitName]:body=>new Promise(r=>{resolve=()=>r(answer(body));})}}),body=makeBody();
  h.api.selectProject('project-1');const old=h.api.begin(body);await h.waitDispatch();assert.equal(h.calls.length,1);
  h.emit({uid:'auth-2'});assert.equal(h.api.selectProject('project-2'),true);h.emit({uid:'auth-1'});
  assert.equal(h.calls.length,1);resolve();assert.deepEqual(await old,{status:'ignored'});
  assert.equal((await h.api.confirm(body)).status,'needs-verification');assert.equal(h.calls.length,1);
  assert.equal(h.api.selectProject('project-1'),true);assert.equal((await h.api.confirm(body)).status,'confirmed');
  assert.equal(h.calls.length,2);assert.equal(h.pending.size,1);
});
test('live UID drift without observer and observer errors deny before storage or ignore outstanding results and remove selection',async()=>{
  const h=harness(),body=makeBody();h.api.selectProject('project-1');h.auth.currentUser={uid:'auth-2'};
  assert.equal((await h.api.begin(body)).status,'denied');assert.equal(h.calls.length+h.counts.read,0);
  h.auth.currentUser={uid:'auth-1'};assert.equal(h.api.selectProject('project-1'),false);
  h.emit(h.auth.currentUser);assert.equal(h.api.selectProject('project-1'),true);h.observerError();
  assert.equal((await h.api.begin(body)).status,'denied');assert.equal(h.calls.length,0);
  let resolve;const g=harness({handlers:{[submitName]:b=>new Promise(r=>{resolve=()=>r(answer(b));})}});
  g.api.selectProject('project-1');const task=g.api.begin(body);await g.waitDispatch();g.auth.currentUser=null;resolve();
  assert.deepEqual(await task,{status:'ignored'});assert.equal(g.pending.size,1);
});
test('project changes and close invalidate outstanding begin or confirm; late observers never restore a closed boundary',async()=>{
  for(const phase of ['begin','confirm']){
    let resolve;const handlers=phase==='begin'?{[submitName]:b=>new Promise(r=>{resolve=()=>r(answer(b));})}:{[confirmName]:b=>new Promise(r=>{resolve=()=>r(answer(b));})};
    const h=harness({handlers}),body=makeBody();h.api.selectProject('project-1');
    if(phase==='confirm')assert.equal((await h.api.begin(body)).status,'acknowledged');
    const old=h.api[phase](body);await h.waitDispatch(phase==='begin'?1:2);
    const before=h.calls.length,late=h.late();h.api.selectProject('project-2');
    assert.equal(h.api.close(),true);assert.equal(h.api.close(),true);assert.equal(h.counts.unsubscribe,1);
    resolve();assert.deepEqual(await old,{status:'ignored'});h.auth.currentUser={uid:'auth-1'};late(h.auth.currentUser);
    assert.equal(h.api.selectProject('project-1'),false);assert.deepEqual(await h.api.confirm(body),{status:'denied'});assert.equal(h.calls.length,before);assert.equal(h.pending.size,1);
  }
});
test('activation change explicitly closes and unsubscribes; re-enable cannot silently recover selection or a previous response',async()=>{
  let resolve;const h=harness({handlers:{[submitName]:b=>new Promise(r=>{resolve=()=>r(answer(b));})}}),body=makeBody();
  h.api.selectProject('project-1');const old=h.api.begin(body);await h.waitDispatch();h.setMode('disabled');h.api.activationChanged();h.setMode('enabled');
  resolve();assert.deepEqual(await old,{status:'ignored'});assert.equal(h.api.selectProject('project-1'),false);
  assert.deepEqual(await h.api.confirm(body),{status:'denied'});assert.equal(h.calls.length,1);assert.equal(h.counts.unsubscribe,1);assert.equal(h.pending.size,1);
  let subscribed=0;assert.throws(()=>boundary({...h.options,onAuthStateChanged:()=>{subscribed++;},readActivationMode:()=> 'disabled'}),/^Error: FIELD_SUBMISSION_AUTH_BOUNDARY_UNAVAILABLE$/);
  assert.equal(subscribed,0);
});
test('reentrant persistence/Auth callbacks stop stale dispatch, malformed or unsupported requests leave legacy records untouched',async()=>{
  const h=harness(),body=makeBody();h.api.selectProject('project-1');h.setReadHook(()=>h.emit({uid:'auth-2'}));
  assert.deepEqual(await h.api.begin(body),{status:'ignored'});assert.equal(h.calls.length+h.counts.create,0);
  const g=harness(),legacy=[{kind:'dailyReport'},{ownerless:true},{status:'draft'}],before=copy(legacy);g.api.selectProject('project-1');
  for(const value of [...legacy,{...body,formType:'incident-report'},{...body,formType:'daily-report'},{...body,status:'draft'}]){
    assert.equal((await g.api.begin(value)).status,'denied');assert.notEqual((await g.api.confirm(value)).status,'confirmed');
  }
  assert.deepEqual(legacy,before);assert.equal(g.calls.length+g.counts.create+g.counts.read,0);
  for(const file of ['assets/js/linked-field-submission-sdk-ports.js','assets/js/linked-field-submission-auth-boundary.js']){
    const source=fs.readFileSync(file,'utf8');assert.doesNotMatch(source,/localStorage|indexedDB|addDoc|setItem|removeItem|fetch\(|setTimeout|console\./);
    for(const active of ['index.html','projects.html','functions/index.js','functions-employee-link/index.js'])assert.ok(!fs.readFileSync(active,'utf8').includes(file.split('/').at(-1)));
  }
});
test('synchronous activation readers cannot switch live Auth after its first read and dispatch under the new account',async()=>{
  for(let point=1;point<=32;point++){
    const h=harness(),body=makeBody();h.api.close();let reads=0,armed=false,dispatchedUid=null;
    const opts={...h.options,callables:{[submitName]:async b=>{dispatchedUid=h.auth.currentUser?.uid;return answer(b);},[confirmName]:async b=>answer(b)},
      readActivationMode:()=>{if(armed&&++reads===point)h.auth.currentUser={uid:'auth-2'};return 'enabled';}};
    const api=boundary(opts);api.selectProject('project-1');armed=true;
    await api.begin(body);
    assert.ok(dispatchedUid===null||dispatchedUid==='auth-1','No dispatch as a different live account at reader point '+point);
    api.close();
  }
});
test('failed observer setup and throwing unsubscribe stay fixed and closed; no late observer can restore storage or routing',async()=>{
  const h=harness();h.api.close();let late,reads=0;
  for(const subscribe of [(_a,next)=>{late=next;next({uid:'auth-1'});return null;},()=>{throw Error('PRIVATE observer setup');}]){
    assert.throws(()=>boundary({...h.options,onAuthStateChanged:subscribe,readPending:()=>{reads++;return null;}}),/^Error: FIELD_SUBMISSION_AUTH_BOUNDARY_UNAVAILABLE$/);
    if(late)late({uid:'auth-1'});
  }
  const api=boundary({...h.options,onAuthStateChanged:(_auth,next)=>{late=next;next(h.auth.currentUser);return()=>{throw Error('PRIVATE unsubscribe');};}});
  api.selectProject('project-1');assert.equal(api.close(),false);assert.equal(api.close(),false);late({uid:'auth-1'});
  assert.equal(api.selectProject('project-1'),false);assert.deepEqual(await api.begin(makeBody()),{status:'denied'});
  assert.equal(reads+h.calls.length,0);
});
test('composed malformed and unavailable confirmations retain exact pending data and never resubmit, including late failure after selection changes',async()=>{
  for(const response of [null,{data:{status:'completed'}},'THROW']){
    const h=harness({handlers:{[confirmName]:()=>{if(response==='THROW')throw Error('PRIVATE provider path');return response;}}}),body=makeBody();
    h.api.selectProject('project-1');assert.equal((await h.api.begin(body)).status,'acknowledged');const before=copy(h.pending);
    assert.deepEqual(await h.api.confirm(body),{status:'needs-verification'});assert.deepEqual(h.pending,before);
    assert.deepEqual(h.calls.map(c=>c.name),[submitName,confirmName]);assert.deepEqual(await h.api.begin(body),{status:'needs-verification'});assert.equal(h.calls.length,2);
  }
  let reject;const h=harness({handlers:{[confirmName]:()=>new Promise((_resolve,r)=>{reject=r;})}}),body=makeBody();
  h.api.selectProject('project-1');await h.api.begin(body);const old=h.api.confirm(body),before=copy(h.pending);
  await h.waitDispatch(2);
  h.api.selectProject('project-2');reject(Error('PRIVATE stale failure'));
  assert.deepEqual(await old,{status:'ignored'});assert.deepEqual(h.pending,before);assert.equal(h.calls.length,2);
});
