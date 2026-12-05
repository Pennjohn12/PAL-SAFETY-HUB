import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const controller=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
const source=fs.readFileSync(new URL('../assets/js/linked-field-history-browser-composition.js',import.meta.url),'utf8');
const create=new Function(controller.replace('export function','function')+'\n'+source.replace(/^import[^\n]*\n/,'').replace('export function','function')+
  ';return createLinkedFieldHistoryBrowserComposition;')();
const id='s_'+'1'.repeat(64);
const record=()=>({id,formKey:'incident-report',documentData:{incident_description:'Synthetic confidential report'},status:'needs-review',createdAt:{seconds:100,nanoseconds:123}});
const change=()=>({action:'grant',projectId:'project-1',submissionId:id,reviewerUid:'reviewer-2',expectedVersion:0,
  correlationId:'correlation-123',idempotencyKey:'reviewer-key-123'});
function fixture(){
  let current={actorUid:'actor-1',projectId:'project-1'},mode='enabled';const pending=[],shown=[],calls=[];
  const callables={getLinkedEmployeeFieldRecordV1:request=>{calls.push(['read',request]);return new Promise((resolve,reject)=>pending.push({resolve,reject}));},
    changeIncidentReviewerV1:request=>{calls.push(['change',request]);return new Promise((resolve,reject)=>pending.push({resolve,reject}));}};
  const options={callables,getContext:()=>({...current}),render:value=>shown.push(value),clear:()=>{shown.length=0;},readActivationMode:()=>mode};
  const api=create(options);return {api,callables,options,pending,shown,calls,mode:v=>{mode=v;},context:v=>{current=v;}};
}
test('callable data enters actual view controller with exact selectors, captured immutable ports and no browser authority',async()=>{
  const f=fixture();f.callables.getLinkedEmployeeFieldRecordV1=()=>{throw Error('must remain captured');};
  const promise=f.api.load(id);assert.deepEqual(f.calls[0][1],{projectId:'project-1',submissionId:id});
  f.pending[0].resolve({data:record()});assert.deepEqual(await promise,{status:'loaded'});assert.equal(f.shown.length,1);
  assert.ok(Object.isFrozen(f.shown[0].documentData));
  for(const bad of [{...record(),actorUid:'forged'},{...record(),id:'other'}]){
    const p=f.api.load(id);f.pending.at(-1).resolve({data:bad});assert.equal((await p).status,'denied');assert.equal(f.shown.length,0);
  }
});
test('disabled mode session/project change reset and malformed SDK envelopes clear without fallback',async()=>{
  for(const transition of [f=>f.mode('disabled'),f=>f.api.reset(),f=>f.context({actorUid:'other',projectId:'project-1'}),
    f=>f.context({actorUid:'actor-1',projectId:'other'})]){
    const f=fixture(),p=f.api.load(id);transition(f);f.pending[0].resolve({data:record()});
    assert.notEqual((await p).status,'loaded');assert.equal(f.shown.length,0);
  }
  const f=fixture();f.mode('disabled');assert.equal((await f.api.load(id)).status,'denied');assert.equal(f.calls.length,0);
  f.mode('enabled');const p=f.api.load(id);f.pending[0].resolve({data:record(),extra:'secret'});
  assert.equal((await p).status,'denied');assert.equal(f.shown.length,0);
});
test('reviewer requests retain exact original key/version, validate bounded acknowledgements and never imply access or retry',async()=>{
  const f=fixture(),body=change(),p=f.api.changeReviewer(body),sent=f.calls[0][1];
  body.idempotencyKey='mutated';body.reviewerUid='other';assert.equal(sent.idempotencyKey,'reviewer-key-123');assert.ok(Object.isFrozen(sent));
  f.pending[0].resolve({data:{status:'recorded',action:'grant',version:1,correlationId:'correlation-123'}});
  assert.deepEqual(await p,{status:'recorded',action:'grant',version:1,correlationId:'correlation-123'});assert.equal(f.shown.length,0);assert.equal(f.calls.length,1);
  const bads=[{actorUid:'forged'},{projectId:'other'},{expectedVersion:Number.MAX_SAFE_INTEGER},{idempotencyKey:'short'},{action:'approve'}];
  for(const bad of bads){const n=f.calls.length;assert.equal((await f.api.changeReviewer({...change(),...bad})).status,'denied');assert.equal(f.calls.length,n);}
});
test('lost malformed denied or stale reviewer replies stay unconfirmed or ignored with no automatic retry and no newer-view clearing',async()=>{
  for(const result of [null,{data:{status:'recorded',action:'grant',version:2,correlationId:'correlation-123'}},
    {data:{status:'recorded',action:'grant',version:1,correlationId:'wrong'}}]){
    const f=fixture(),p=f.api.changeReviewer(change());
    if(result===null)f.pending[0].reject(Error('private token/path'));else f.pending[0].resolve(result);
    assert.deepEqual(await p,{status:'unconfirmed'});assert.equal(f.calls.length,1);assert.equal(f.shown.length,0);
  }
  const f=fixture(),old=f.api.changeReviewer(change()),next=f.api.load(id);
  f.pending[1].resolve({data:record()});assert.equal((await next).status,'loaded');
  f.pending[0].reject(Error('private'));assert.equal((await old).status,'ignored');assert.equal(f.shown.length,1);
});
test('unwired composition exposes no storage list URL role/email authority SDK import or active page hookup',()=>{
  assert.doesNotMatch(source,/fetch\(|https?:|localStorage|sessionStorage|innerHTML|console\.|getDocs\(|onSnapshot\(|\.role|\.email|firebasejs/);
  for(const file of ['../index.html','../projects.html','../assets/js/config/pal-firebase.js'])
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/linked-field-history-browser-composition/);
});
test('failed content clearing denies both read and reviewer change before any callable and reports reset failure',async()=>{
  let calls=0;
  const api=create({callables:{getLinkedEmployeeFieldRecordV1:()=>{calls++;},changeIncidentReviewerV1:()=>{calls++;}},
    getContext:()=>({actorUid:'actor-1',projectId:'project-1'}),render:()=>{},clear:()=>{throw Error('private DOM detail');},readActivationMode:()=> 'enabled'});
  assert.equal(api.reset(),false);assert.deepEqual(await api.load(id),{status:'denied'});
  assert.deepEqual(await api.changeReviewer(change()),{status:'denied'});assert.equal(calls,0);
});
