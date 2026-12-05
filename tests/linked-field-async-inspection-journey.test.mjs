// INACTIVE integration CONTRACT with asynchronous synthetic atomic storage.
// Actual local policies/controllers, but NOT IndexedDB/browser durability,
// encryption, SDK/HTTP/JWT/Auth provider, rules or accepted real user workflow.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createLinkedFieldSubmissionAuthBoundary as boundary} from '../assets/js/linked-field-submission-auth-boundary.js';
import {createLinkedFieldHistoryController as historyController} from '../assets/js/linked-field-history-controller.js';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const require=createRequire(import.meta.url),{reviewInspection}=require('../functions/linked-field-completion-policy');
const {createLinkedFieldHistoryTransaction}=require('../functions/linked-field-history-transaction');
const catalog=require('../functions/linked-field-form-catalog.json'),copy=structuredClone;
const gate=()=>Promise.withResolvers();
const key=v=>JSON.stringify([v.actorUid,v.projectId??v.request.projectId,v.idempotencyKey??v.request.idempotencyKey]);
function setup(){
  const f=fixture(),server=f.make(reviewInspection),pending=new Map();
  const legacy=Object.freeze([{kind:'dailyReport',payload:'HELD'},{ownerless:true},{draft:true},{formType:'incident-report'}]);
  const body={...f.body,boundedFormPayload:{date:'2026-10-28',inspector_name:'Synthetic inspector'}};
  for(const [k,r] of Object.entries(catalog.forms['harness-checklist']))if(r.kind==='radio')body.boundedFormPayload[k]=r.values[0];
  let creates=0,submits=0,confirms=0,reads=0,beforeCreate=async()=>{},afterCommit=async()=>{},readOverride=null;
  const storage={readPending:async k=>{reads++;const row=copy(pending.get(key(k))??null);return readOverride?readOverride(k,row):row;},
    createPending:async entry=>{
      creates++;await beforeCreate();
      // MODEL of the required single create-if-absent transaction: no yield
      // between existence check and commit. Not a browser database adapter.
      if(pending.has(key(entry)))return false;pending.set(key(entry),copy(entry));
      await afterCommit();return true;
    }};
  function client({lostAck=true}={}){
    const auth={currentUser:{uid:'auth-1'}};let observer,project=null,visible=null;
    const history=createLinkedFieldHistoryTransaction({db:f.options.db,authApi:f.options.authApi,
      readTimestamp:f.options.readTimestamp,readIncidentReviewerDecision:null});
    const display=historyController({getContext:()=>({actorUid:auth.currentUser?.uid,projectId:project}),
      readRecord:selector=>history.get(selector,auth.currentUser.uid),render:value=>{visible=value;},clear:()=>{visible=null;}});
    const api=boundary({auth,onAuthStateChanged:(_a,n)=>{observer=n;n(auth.currentUser);return()=>{};},...storage,
      readActivationMode:()=> 'enabled',callables:{
        submitLinkedEmployeeFieldFormV2:async b=>{submits++;const result=await server.submit(b,auth.currentUser.uid,'final');if(lostAck)throw Error('PRIVATE lost acknowledgement');return {data:result};},
        reconcileLinkedEmployeeFieldSubmissionV1:async b=>{confirms++;return {data:await server.reconcile(b,auth.currentUser.uid,'final')};}
      }});
    return {api,history:display,visible:()=>visible,
      select:p=>{display.reset();project=p;return api.selectProject(p);},
      emit:u=>{display.reset();project=null;auth.currentUser=u;observer(u);},
      close:()=>{display.reset();project=null;return api.close();}};
  }
  return {f,body,pending,legacy,storage,client,counts:()=>({creates,submits,confirms,reads}),
    beforeCreate:fn=>{beforeCreate=fn;},afterCommit:fn=>{afterCommit=fn;},readOverride:fn=>{readOverride=fn;}};
}
test('one inspection waits for storage commit/readback, loses acknowledgement, reconstructs client, explicitly confirms then reads authorized history',async()=>{
  const h=setup(),committed=gate(),ack=gate(),held=copy(h.legacy);
  h.afterCommit(async()=>{committed.resolve();await ack.promise;});
  const first=h.client();first.select('project-1');const task=first.api.begin(h.body);
  await committed.promise;assert.equal(h.counts().submits,0);assert.equal(h.pending.size,1);
  ack.resolve();assert.deepEqual(await task,{status:'needs-verification'});assert.equal(h.f.counts().commits,1);
  const stored=copy([...h.pending]),rows=copy(h.f.targetRows());first.close();
  const fresh=h.client();assert.equal(h.counts().confirms,0);fresh.select('project-1');assert.equal(h.counts().confirms,0);
  const restored=copy([...h.pending.values()][0].request),result=await fresh.api.confirm(restored);
  assert.equal(result.status,'confirmed');assert.equal(h.counts().submits,1);assert.equal(h.counts().confirms,1);
  assert.equal(h.f.counts().commits,1);assert.deepEqual(h.f.targetRows(),rows);assert.deepEqual([...h.pending],stored);
  assert.equal(fresh.visible(),null);assert.equal((await fresh.history.load(result.result.submissionId)).status,'loaded');
  assert.deepEqual(fresh.visible().documentData,h.body.boundedFormPayload);
  assert.deepEqual(await fresh.api.begin(restored),{status:'needs-verification'});assert.equal(h.counts().submits,1);
  fresh.emit(null);assert.equal(fresh.visible(),null);assert.deepEqual(h.legacy,held);assert.deepEqual([...h.pending],stored);
});
test('two modeled tabs racing the SAME exact operation have one atomic winner and dispatch only once',async()=>{
  const h=setup(),entered=gate(),release=gate();let arrivals=0;
  h.beforeCreate(async()=>{if(++arrivals===2)entered.resolve();await release.promise;});
  const a=h.client({lostAck:false}),b=h.client({lostAck:false});a.select('project-1');b.select('project-1');
  const one=a.api.begin(h.body),two=b.api.begin(copy(h.body));await entered.promise;
  assert.equal(h.counts().submits,0);release.resolve();
  assert.deepEqual((await Promise.all([one,two])).map(r=>r.status).sort(),['acknowledged','needs-verification']);
  assert.equal(h.pending.size,1);assert.equal(h.counts().submits,1);assert.equal(h.f.counts().commits,1);
});
test('commit-with-lost-storage-ack preserves the exact request and sends nothing; fresh client never guesses it was submitted',async()=>{
  const h=setup();h.afterCommit(async()=>{throw Error('PRIVATE storage acknowledgement');});
  const a=h.client();a.select('project-1');assert.deepEqual(await a.api.begin(h.body),{status:'needs-verification'});
  assert.equal(h.counts().submits,0);assert.equal(h.pending.size,1);const saved=copy([...h.pending]);a.close();
  const b=h.client();b.select('project-1');assert.deepEqual(await b.api.begin(h.body),{status:'needs-verification'});
  assert.deepEqual(await b.api.confirm(h.body),{status:'needs-verification'});
  assert.deepEqual([...h.pending],saved);assert.equal(h.counts().submits,0);assert.equal(h.f.counts().commits,0);
});
test('Auth round trip project change and close during awaited storage commit invalidate dispatch while preserving committed evidence',async()=>{
  for(const transition of [c=>{c.emit({uid:'auth-2'});c.emit({uid:'auth-1'});c.select('project-1');},c=>c.select('project-2'),c=>c.close()]){
    const h=setup(),committed=gate(),release=gate();h.afterCommit(async()=>{committed.resolve();await release.promise;});
    const c=h.client();c.select('project-1');const task=c.api.begin(h.body);await committed.promise;const saved=copy([...h.pending]);
    transition(c);release.resolve();assert.deepEqual(await task,{status:'ignored'});
    assert.equal(h.counts().submits+h.counts().confirms,0);assert.deepEqual([...h.pending],saved);assert.equal(c.visible(),null);
  }
});
test('corrupt or unreadable asynchronous storage blocks dispatch without overwrite, resend or legacy adoption',async()=>{
  for(const value of [{legacy:true},'THROW']){
    const h=setup(),held=copy(h.legacy);h.readOverride(async()=>{if(value==='THROW')throw Error('PRIVATE storage');return value;});
    const c=h.client();c.select('project-1');assert.equal((await c.api.begin(h.body)).status,value==='THROW'?'denied':'needs-verification');
    assert.equal(h.counts().creates+h.counts().submits+h.counts().confirms,0);assert.deepEqual(h.legacy,held);
  }
  const h=setup(),c=h.client();c.select('project-1');await c.api.begin(h.body);const saved=copy([...h.pending]);
  h.readOverride(async()=>null); // inconsistent read MUST NOT turn add-if-absent into overwrite.
  assert.deepEqual(await c.api.begin(h.body),{status:'needs-verification'});
  assert.equal(h.counts().submits,1);assert.deepEqual([...h.pending],saved);
});
test('every awaited read boundary ignores obsolete Auth/project results before dispatch or acknowledgement without deleting evidence',async()=>{
  for(const phase of ['begin','confirm'])for(const position of phase==='begin'?[1,2,3,4]:[1,2,3]){
    const h=setup();
    if(phase==='confirm'){const prior=h.client();prior.select('project-1');await prior.api.begin(h.body);prior.close();}
    const c=h.client({lostAck:false}),entered=gate(),release=gate();c.select('project-1');let reads=0;
    h.readOverride(async(_key,row)=>{if(++reads===position){entered.resolve();await release.promise;}return row;});
    const task=c.api[phase](h.body);await entered.promise;
    const pending=copy([...h.pending]),rows=copy(h.f.targetRows());
    if(position%3===0)c.close();else if(position%2===0)c.select('project-2');else{c.emit({uid:'auth-2'});c.emit({uid:'auth-1'});c.select('project-1');}
    release.resolve();assert.deepEqual(await task,{status:'ignored'});
    assert.deepEqual([...h.pending],pending);assert.deepEqual(h.f.targetRows(),rows);assert.equal(c.visible(),null);
    assert.equal(h.counts().submits,phase==='confirm'||position===4?1:0);
  }
});
test('an asynchronous readback that contradicts the committed exact request never permits dispatch or rewrites the committed request',async()=>{
  const h=setup(),c=h.client();c.select('project-1');let reads=0;
  h.readOverride(async(_key,row)=>{reads++;if(reads===2)return {...row,request:{...row.request,correlationId:'corrupt-correlation-123'}};return row;});
  assert.deepEqual(await c.api.begin(h.body),{status:'needs-verification'});assert.equal(h.counts().submits+h.counts().confirms,0);
  assert.equal(h.pending.size,1);assert.deepEqual([...h.pending.values()][0].request,h.body);assert.equal(h.f.counts().commits,0);
});
test('a retired storage operation neither blocks a new session nor releases that session busy guard when its old finally runs',async()=>{
  const h=setup(),c=h.client({lostAck:false}),reading=gate(),releaseRead=gate(),committed=gate(),releaseCommit=gate();
  let first=true;h.readOverride(async(_key,row)=>{if(first){first=false;reading.resolve();await releaseRead.promise;}return row;});
  h.afterCommit(async()=>{committed.resolve();await releaseCommit.promise;});
  c.select('project-1');const old=c.api.begin(h.body);await reading.promise;
  c.emit({uid:'auth-2'});c.emit({uid:'auth-1'});c.select('project-1');
  const current=c.api.begin({...h.body,idempotencyKey:'new-session-operation-123'});
  assert.equal(await Promise.race([current.then(r=>r.status),committed.promise.then(()=> 'COMMIT')]),'COMMIT');
  releaseRead.resolve();assert.deepEqual(await old,{status:'ignored'});
  assert.deepEqual(await c.api.begin({...h.body,idempotencyKey:'third-operation-123'}),{status:'busy'});
  releaseCommit.resolve();assert.equal((await current).status,'acknowledged');
  assert.equal(h.counts().creates,1);assert.equal(h.counts().submits,1);assert.equal(h.f.counts().commits,1);
});
test('revoked current access denies confirmation and history while clearing private display and preserving pending/legacy evidence',async()=>{
  for(const revoke of [f=>{f.auth.disabled=true;},f=>{f.docs.get('projects/project-1').memberUids=[];}]){
    const h=setup(),c=h.client();c.select('project-1');await c.api.begin(h.body);
    const confirmed=await c.api.confirm(h.body);assert.equal(confirmed.status,'confirmed');
    const id=confirmed.result.submissionId;assert.equal((await c.history.load(id)).status,'loaded');
    const saved=copy([...h.pending]),held=copy(h.legacy),rows=copy(h.f.targetRows());revoke(h.f);
    assert.deepEqual(await c.api.confirm(h.body),{status:'needs-verification'});
    assert.equal((await c.history.load(id)).status,'denied');assert.equal(c.visible(),null);
    assert.deepEqual([...h.pending],saved);assert.deepEqual(h.legacy,held);assert.deepEqual(h.f.targetRows(),rows);assert.equal(h.counts().submits,1);
  }
});
