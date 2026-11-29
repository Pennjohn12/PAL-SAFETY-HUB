// In-memory persistence and real local transaction policy, not durable browser
// storage, HTTP/JWT/Auth providers, SDK, Firestore or runtime qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {createLinkedFieldSubmissionRecovery as create} from '../assets/js/linked-field-submission-recovery.js';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {dispatchLatch} from './helpers/linked-field-dispatch-latch.mjs';
const require=createRequire(import.meta.url);
const {reviewInspection}=require('../functions/linked-field-completion-policy');
const catalog=require('../functions/linked-field-form-catalog.json');
const copy=structuredClone;
const forms=Object.keys(catalog.forms).filter(k=>k!=='incident-report');
function bodyFor(f,type='harness-checklist'){
  const payload={date:'2026-10-27',[type==='scissor-lift-inspection'?'operator_name':'inspector_name']:'Synthetic Inspector'};
  for(const [k,r] of Object.entries(catalog.forms[type]))if(r.kind==='radio')payload[k]=r.values.find(v=>v!=='');
  if(type==='scaffold-checklist')Object.assign(payload,{inspector_signature:'Synthetic Signer',attestation_confirmed:'yes'});
  if(type==='scissor-lift-inspection')Object.assign(payload,{operator_signature:'Synthetic Signer',attestation_confirmed:'yes'});
  return {...f.body,formType:type,boundedFormPayload:payload};
}
function harness(options={}){
  const latch=dispatchLatch();
  const pending=new Map(),counts={create:0,submit:0,reconcile:0},ctx={actorUid:'auth-1',projectId:'project-1'};
  const key=v=>JSON.stringify([v.actorUid,v.projectId??v.request.projectId,v.idempotencyKey??v.request.idempotencyKey]);
  const result=body=>({data:{status:'completed',correlationId:body.correlationId,
    submissionId:'s_'+createHash('sha256').update(JSON.stringify(['linked-field-submission-v1','operation',ctx.actorUid,body.idempotencyKey])).digest('hex')}});
  const ports={getContext:()=>({...ctx}),readPending:k=>copy(pending.get(key(k))??null),
    createPending:e=>{counts.create++;if(pending.has(key(e)))return false;pending.set(key(e),copy(e));return true;},
    submit:async body=>{counts.submit++;latch.signal();return options.submit?options.submit(body):result(body);},
    reconcile:async body=>{counts.reconcile++;latch.signal();return options.reconcile?options.reconcile(body):result(body);}};
  return {pending,counts,ctx,ports,waitDispatch:latch.wait,make:extra=>create({...ports,...extra})};
}
test('seven new canonical inspections survive lost acknowledgement and fresh-client confirmation against actual server policies with zero new writes',async()=>{
  for(const type of forms){
    const f=fixture(),body=bodyFor(f,type),server=f.make(reviewInspection);
    const h=harness({submit:async b=>{await server.submit(b,'auth-1','final');throw Error('PRIVATE lost acknowledgement');},
      reconcile:async b=>({data:await server.reconcile(b,'auth-1','final')})});
    assert.deepEqual(await h.make().begin(body),{status:'needs-verification'});
    assert.equal(h.counts.submit,1);assert.equal(f.counts().commits,1);const before=copy(f.targetRows());
    const restored=[...h.pending.values()][0].request,confirmed=await h.make().confirm(restored);
    assert.equal(confirmed.status,'confirmed');assert.ok(['completed','completed-with-defects'].includes(confirmed.result.status));
    assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,1);assert.equal(h.counts.reconcile,1);assert.equal(h.pending.size,1);
    assert.deepEqual(await h.make().begin(body),{status:'needs-verification'});assert.equal(h.counts.submit,1);
  }
});
test('failed persistence, non-durable readback and malformed records dispatch nothing and never overwrite old queue data',async()=>{
  const body=fixture().body;
  for(const override of [()=>({createPending:()=>{throw Error('PRIVATE storage');}}),()=>({createPending:()=>false}),
    ()=>({createPending:()=>true}),()=>({readPending:()=>({legacy:true})}),()=>({readPending:()=>Promise.resolve({legacy:true})})]){
    const h=harness(),before=copy(h.pending);const r=await h.make(override()).begin(body);
    assert.ok(['denied','needs-verification'].includes(r.status));assert.equal(h.counts.submit+h.counts.reconcile,0);assert.deepEqual(h.pending,before);
  }
});
test('valid initial acknowledgement retains the request and later confirmation still requires current project authorization',async()=>{
  const f=fixture(),body=bodyFor(f),server=f.make(reviewInspection);
  const h=harness({submit:async b=>({data:await server.submit(b,'auth-1','final')}),reconcile:async b=>({data:await server.reconcile(b,'auth-1','final')})});
  const result=await h.make().begin(body);assert.equal(result.status,'acknowledged');assert.equal(h.pending.size,1);
  const before=copy(h.pending);f.docs.get('projects/project-1').memberUids=[];
  assert.deepEqual(await h.make().confirm(body),{status:'needs-verification'});assert.deepEqual(h.pending,before);assert.equal(f.counts().commits,1);
});
test('unavailable rejected and malformed confirmation preserves pending bytes without resend or success claim',async()=>{
  for(const reply of [null,{data:null},{data:{status:'completed'}},{data:{status:'draft',submissionId:'s_'+'0'.repeat(64),correlationId:'correlation-123'}},
    {data:{status:'completed',submissionId:'s_'+'0'.repeat(64),correlationId:'correlation-123'}},'THROW']){
    const h=harness({submit:async()=>{throw Error('PRIVATE uncertain');},reconcile:async()=>{if(reply==='THROW')throw Error('PRIVATE denied');return reply;}});
    const body=fixture().body;await h.make().begin(body);const before=copy(h.pending);
    assert.deepEqual(await h.make().confirm(body),{status:'needs-verification'});assert.deepEqual(h.pending,before);
    assert.equal(h.counts.submit,1);assert.equal(h.counts.reconcile,1);
  }
});
test('altered payload key correlation and project cannot confirm the retained request or fabricate success',async()=>{
  const f=fixture(),body=bodyFor(f),server=f.make(reviewInspection);
  const h=harness({submit:async b=>{await server.submit(b,'auth-1','final');throw Error();},reconcile:async b=>({data:await server.reconcile(b,'auth-1','final')})});
  await h.make().begin(body);const before=copy(h.pending),docs=copy(f.targetRows());
  for(const change of [b=>{b.boundedFormPayload.inspector_name='Changed';},b=>{b.idempotencyKey='different-key-123';},
    b=>{b.correlationId='different-correlation-123';},b=>{b.projectId='project-other';}]){
    const b=copy(body);change(b);assert.notEqual((await h.make().confirm(b)).status,'confirmed');
  }
  assert.equal(h.counts.reconcile,0);assert.deepEqual(h.pending,before);
  const stored=[...h.pending.values()][0];stored.request.boundedFormPayload.inspector_name='Changed';
  assert.deepEqual(await h.make().confirm(stored.request),{status:'needs-verification'});assert.equal(h.counts.reconcile,1);
  assert.deepEqual(f.targetRows(),docs);assert.equal(f.counts().commits,1);
});
test('reset signout and account or project switches ignore stale responses and prevent callback-induced stale dispatch',async()=>{
  const body=fixture().body;
  for(const change of [(h,c)=>c.reset(),h=>{h.ctx.actorUid='auth-2';},h=>{h.ctx.projectId='project-2';},h=>{h.ctx.actorUid='';}]){
    let resolve;const h=harness({submit:()=>new Promise(r=>{resolve=r;})}),c=h.make();
    const task=c.begin(body);await h.waitDispatch();assert.equal(h.counts.submit,1);change(h,c);
    resolve({data:{status:'completed',submissionId:'s_'+'0'.repeat(64),correlationId:body.correlationId}});
    assert.deepEqual(await task,{status:'ignored'});assert.equal(h.pending.size,1);assert.equal(h.counts.reconcile,0);
  }
  for(const port of ['getContext','readPending','createPending']){
    const h=harness();let c;c=h.make({[port]:(...args)=>{c.reset();return h.ports[port](...args);}});
    assert.deepEqual(await c.begin(body),{status:'ignored'});assert.equal(h.counts.submit+h.counts.reconcile,0);
  }
});
test('current server revocation denies confirmation without treating absent authorization as proof of no earlier commit',async()=>{
  const f=fixture(),body=bodyFor(f),server=f.make(reviewInspection);
  const h=harness({submit:async b=>{await server.submit(b,'auth-1','final');throw Error();},reconcile:async b=>({data:await server.reconcile(b,'auth-1','final')})});
  await h.make().begin(body);const before=copy(f.targetRows());f.auth.disabled=true;
  assert.deepEqual(await h.make().confirm(body),{status:'needs-verification'});assert.deepEqual(f.targetRows(),before);assert.equal(h.pending.size,1);
});
test('concurrent explicit attempts dispatch once and an Auth round trip with reset cannot acknowledge the old operation',async()=>{
  const body=fixture().body;let resolve;
  const h=harness({submit:()=>new Promise(r=>{resolve=r;})}),c=h.make();
  const pending=c.begin(body);
  assert.deepEqual(await c.begin(body),{status:'busy'});assert.deepEqual(await c.confirm(body),{status:'busy'});
  await h.waitDispatch();
  assert.equal(h.counts.submit,1);assert.equal(h.counts.create,1);
  h.ctx.actorUid='auth-2';c.reset();h.ctx.actorUid='auth-1';c.reset();
  resolve({data:{status:'completed',submissionId:'s_'+'0'.repeat(64),correlationId:body.correlationId}});
  assert.deepEqual(await pending,{status:'ignored'});assert.equal(h.pending.size,1);
});
test('copied requests resist caller mutation and confirmation refuses response traps and retained-request replacement',async()=>{
  const body=fixture().body;let resolve,dispatched;
  const h=harness({submit:b=>{dispatched=b;return new Promise(r=>{resolve=r;});}}),c=h.make();
  const task=c.begin(body);body.boundedFormPayload.manufacturer_name='Changed after dispatch';
  await h.waitDispatch();
  assert.equal(dispatched.boundedFormPayload.manufacturer_name,'Synthetic');assert.equal(Object.isFrozen(dispatched.boundedFormPayload),true);
  resolve({get data(){throw Error('PRIVATE response accessor');}});
  assert.deepEqual(await task,{status:'needs-verification'});
  const retained=[...h.pending.values()][0].request;
  const confirm=h.make({reconcile:async()=>{
    [...h.pending.values()][0].request.correlationId='replacement-correlation-123';
    return {data:{status:'completed',correlationId:retained.correlationId,submissionId:'s_'+createHash('sha256')
      .update(JSON.stringify(['linked-field-submission-v1','operation','auth-1',retained.idempotencyKey])).digest('hex')}};
  }});
  assert.deepEqual(await confirm.confirm(copy(retained)),{status:'needs-verification'});assert.equal(h.counts.submit,1);
});
test('legacy reports drafts incidents unknown and ownerless rows remain unsupported and preserved, without a fallback',async()=>{
  const h=harness(),legacy=[{kind:'dailyReport',data:{notes:'retained'}},{ownerless:true},{draft:true}];
  const before=copy(legacy),body=fixture().body;
  for(const b of [{...body,formType:'incident-report'},{...body,formType:'dailyReport'},{...body,status:'draft'},...legacy]){
    assert.equal((await h.make().begin(b)).status,'denied');assert.notEqual((await h.make().confirm(b)).status,'confirmed');
  }
  assert.deepEqual(legacy,before);assert.equal(h.counts.submit+h.counts.reconcile,0);assert.equal(h.pending.size,0);
  const source=fs.readFileSync('assets/js/linked-field-submission-recovery.js','utf8');
  assert.doesNotMatch(source,/localStorage|indexedDB|addDoc|setItem|removeItem|fetch\(|firebase|setTimeout|console\./);
  for(const file of ['index.html','projects.html','functions/index.js','functions-employee-link/index.js'])
    assert.ok(!fs.readFileSync(file,'utf8').includes('linked-field-submission-recovery'));
});
