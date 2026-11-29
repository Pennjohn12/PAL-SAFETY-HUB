import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
const compiled=(source,name,keys=[],values=[])=>new Function(...keys,source.replace(/^import[^\n]*\n/gm,'').replace('export function','function')+';return '+name+';')(...values);
const controller=compiled(read('linked-field-history-controller.js'),'createLinkedFieldHistoryController');
const detail=compiled(read('linked-field-history-browser-composition.js'),'createLinkedFieldHistoryBrowserComposition',['createLinkedFieldHistoryController'],[controller]);
const catalog=compiled(read('linked-field-history-catalog-controller.js'),'createLinkedFieldHistoryCatalogController');
const create=compiled(read('linked-field-history-workspace.js'),'createLinkedFieldHistoryWorkspace',
  ['createLinkedFieldHistoryBrowserComposition','createLinkedFieldHistoryCatalogController'],[detail,catalog]);
const id='s_'+'1'.repeat(64),descriptor={id,formKey:'incident-report',status:'needs-review',createdAt:{seconds:100,nanoseconds:0}};
const page=()=>({data:{scope:'mine',items:[{...descriptor}],nextAfter:null}});
const record=()=>({data:{...descriptor,documentData:{incident_description:'Synthetic private incident'}}});
const change=()=>({action:'grant',projectId:'project-1',submissionId:id,reviewerUid:'reviewer-2',expectedVersion:0,
  correlationId:'correlation-123',idempotencyKey:'reviewer-key-123'});
function fixture(){
  let context={actorUid:'auth-1',projectId:'project-1'},mode='enabled';const shown={catalog:[],record:[]},calls=[],pending=[];
  const port=kind=>data=>{calls.push({kind,data});return new Promise((resolve,reject)=>pending.push({resolve,reject}));};
  const options={callables:{listLinkedEmployeeFieldHistoryV1:port('list'),getLinkedEmployeeFieldRecordV1:port('read'),changeIncidentReviewerV1:port('change')},
    getContext:()=>({...context}),catalogView:{render:p=>shown.catalog.push(p),clear:()=>{shown.catalog.length=0;}},
    recordView:{render:r=>shown.record.push(r),clear:()=>{shown.record.length=0;}},readActivationMode:()=>mode};
  return {api:create(options),options,shown,calls,pending,context:v=>{context=v;},mode:v=>{mode=v;}};
}
test('workspace uses actual controllers with exact three captured ports and clears list before opening freshly authorized detail',async()=>{
  const f=fixture();f.options.callables.listLinkedEmployeeFieldHistoryV1=()=>{throw Error('not captured');};
  const p=f.api.list('mine');f.pending[0].resolve(page());assert.equal((await p).status,'loaded');assert.equal(f.shown.catalog.length,1);
  const q=f.api.open(id);assert.equal(f.shown.catalog.length,0);assert.equal(f.shown.record.length,0);
  f.pending[1].resolve(record());assert.equal((await q).status,'loaded');assert.equal(f.shown.record[0].documentData.incident_description,'Synthetic private incident');
  assert.deepEqual(f.calls.map(x=>x.data),[{projectId:'project-1',scope:'mine',after:null},{projectId:'project-1',submissionId:id}]);
});
test('pending list and detail cannot restore or clear the newer opposite channel',async()=>{
  const f=fixture(),old=f.api.list('mine'),fresh=f.api.open(id);f.pending[1].resolve(record());assert.equal((await fresh).status,'loaded');
  f.pending[0].resolve(page());assert.equal((await old).status,'ignored');assert.equal(f.shown.catalog.length,0);assert.equal(f.shown.record.length,1);
  const s=fixture(),prior=s.api.open(id),next=s.api.list('mine');s.pending[1].resolve(page());assert.equal((await next).status,'loaded');
  s.pending[0].reject(Error('private backend'));assert.equal((await prior).status,'ignored');assert.equal(s.shown.catalog.length,1);assert.equal(s.shown.record.length,0);
});
test('reviewer mutation invalidates both channels and never refreshes grants optimistically or retries a lost receipt',async()=>{
  const f=fixture(),old=f.api.open(id),p=f.api.changeReviewer(change());assert.deepEqual(f.calls[1].data,change());
  f.pending[1].reject(Error('private lost response'));assert.deepEqual(await p,{status:'unconfirmed'});
  f.pending[0].resolve(record());assert.equal((await old).status,'ignored');assert.equal(f.shown.record.length,0);assert.equal(f.shown.catalog.length,0);
  assert.equal(f.calls.length,2);assert.equal(f.calls[1].data.idempotencyKey,'reviewer-key-123');
});
test('reset, disabled mode and changed account/project cannot leave or resurrect either channel',async()=>{
  for(const transition of [f=>f.api.reset(),f=>f.mode('disabled'),f=>f.context({actorUid:'other',projectId:'project-1'}),
    f=>f.context({actorUid:'auth-1',projectId:'other'})]){
    const f=fixture(),p=f.api.open(id);transition(f);f.pending[0].resolve(record());assert.notEqual((await p).status,'loaded');
    assert.equal(f.shown.record.length,0);assert.equal(f.shown.catalog.length,0);
  }
  const f=fixture();f.mode('disabled');assert.equal((await f.api.list('mine')).status,'denied');assert.equal(f.calls.length,0);
});
test('failed clear blocks all backend actions and synchronous clear reentrancy cannot clobber the newer operation',async()=>{
  const f=fixture();let otherClears=0;f.options.recordView.clear=()=>{throw Error('private DOM');};f.options.catalogView.clear=()=>{otherClears++;};
  const api=create(f.options);assert.equal((await api.open(id)).status,'denied');assert.equal(f.calls.length,0);assert.equal(otherClears,1);
  const s=fixture();let reenter=true,workspace,newer;s.options.recordView.clear=()=>{s.shown.record.length=0;if(reenter){reenter=false;newer=workspace.list('mine');}};
  workspace=create(s.options);const old=workspace.open(id);assert.equal((await old).status,'ignored');assert.equal(s.calls.length,1);assert.equal(s.calls[0].kind,'list');
  s.pending[0].resolve(page());assert.equal((await newer).status,'loaded');assert.equal(s.shown.catalog.length,1);
});
test('workspace rejects authority-shaped options and remains unwired with no SDK or legacy store fallback',()=>{
  const f=fixture();assert.throws(()=>create({...f.options,role:'admin'}),/FIELD_HISTORY_WORKSPACE_UNAVAILABLE/);
  assert.throws(()=>create({...f.options,callables:{...f.options.callables,searchAll:()=>{}}}),/FIELD_HISTORY_WORKSPACE_UNAVAILABLE/);
  const source=read('linked-field-history-workspace.js');assert.doesNotMatch(source,/firebase|collectionGroup|localStorage|sessionStorage|fetch\(|https?:|console\./);
  for(const file of ['../projects.html','../index.html','../functions/index.js','../functions-employee-link/index.js'])
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/createLinkedFieldHistoryWorkspace/);
});
test('reset during the pre-dispatch activation callback cancels the original request before any backend call',async()=>{
  const f=fixture();let first=true,api;
  f.options.readActivationMode=()=>{if(first){first=false;api.reset();}return 'enabled';};
  api=create(f.options);const p=api.open(id);
  assert.equal(f.calls.length,0,'an invalidated operation must not dispatch after reset');
  assert.equal((await p).status,'ignored');assert.equal(f.shown.record.length,0);assert.equal(f.shown.catalog.length,0);
});
