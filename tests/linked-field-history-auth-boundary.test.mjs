// Actual local composition with synthetic Auth/RPC ports, NOT browser SDK/E2E.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
const compile=(source,name,keys=[],values=[])=>new Function(...keys,source.replace(/^import[^\n]*\n/gm,'').replace('export function','function')+';return '+name+';')(...values);
const recordController=compile(read('linked-field-history-controller.js'),'createLinkedFieldHistoryController');
const detail=compile(read('linked-field-history-browser-composition.js'),'createLinkedFieldHistoryBrowserComposition',['createLinkedFieldHistoryController'],[recordController]);
const catalog=compile(read('linked-field-history-catalog-controller.js'),'createLinkedFieldHistoryCatalogController');
const workspace=compile(read('linked-field-history-workspace.js'),'createLinkedFieldHistoryWorkspace',
  ['createLinkedFieldHistoryBrowserComposition','createLinkedFieldHistoryCatalogController'],[detail,catalog]);
const create=compile(read('linked-field-history-auth-boundary.js'),'createLinkedFieldHistoryAuthBoundary',['createLinkedFieldHistoryWorkspace'],[workspace]);
const id='s_'+'1'.repeat(64),metadata={id,formKey:'incident-report',status:'needs-review',createdAt:{seconds:100,nanoseconds:0}};
const page=()=>({data:{scope:'mine',items:[metadata],nextAfter:null}});
const record=()=>({data:{...metadata,documentData:{incident_description:'Synthetic private incident'}}});
function fixture({immediate=false}={}){
  const auth={currentUser:immediate?{uid:'auth-1'}:null},shown={catalog:[],record:[]},calls=[],pending=[];
  let next,error,subscriptions=0,unsubscribes=0,clearHook=()=>{},clearFails=false,mode='enabled';
  const port=kind=>data=>{calls.push({kind,data});return new Promise((resolve,reject)=>pending.push({resolve,reject}));};
  const options={auth,onAuthStateChanged:(actual,n,e)=>{assert.equal(actual,auth);subscriptions++;next=n;error=e;if(immediate)n(auth.currentUser);return ()=>{unsubscribes++;};},
    callables:{listLinkedEmployeeFieldHistoryV1:port('list'),getLinkedEmployeeFieldRecordV1:port('read'),changeIncidentReviewerV1:port('change')},
    catalogView:{render:p=>shown.catalog.push(p),clear:()=>{if(clearFails)throw Error('sensitive DOM');shown.catalog.length=0;}},
    recordView:{render:r=>shown.record.push(r),clear:()=>{if(clearFails)throw Error('sensitive DOM');shown.record.length=0;clearHook();}},
    readActivationMode:()=>mode};
  const api=create(options);
  return {api,options,auth,shown,calls,pending,emit:(user)=>{auth.currentUser=user;next(user);},observerError:()=>error(Error('sensitive Auth')),
    callback:()=>next,hook:fn=>{clearHook=fn;},failClear:v=>{clearFails=v;},mode:v=>{mode=v;},counts:()=>({subscriptions,unsubscribes})};
}
test('auth boundary waits for observed sign-in and explicit project; real workspace sends only scoped requests and clears signout',async()=>{
  const f=fixture();assert.equal((await f.api.list('mine')).status,'denied');assert.equal(f.calls.length,0);
  f.emit({uid:'auth-1',email:'ignored@example.invalid',role:'Admin'});
  assert.equal((await f.api.open(id)).status,'denied');assert.equal(f.calls.length,0);
  assert.equal(f.api.selectProject('project-1'),true);
  const list=f.api.list('mine');f.pending[0].resolve(page());assert.equal((await list).status,'loaded');assert.equal(f.shown.catalog.length,1);
  const open=f.api.open(id);assert.equal(f.shown.catalog.length,0);f.pending[1].resolve(record());assert.equal((await open).status,'loaded');
  assert.deepEqual(f.calls.map(x=>x.data),[{projectId:'project-1',scope:'mine',after:null},{projectId:'project-1',submissionId:id}]);
  f.emit(null);assert.equal(f.shown.record.length,0);assert.equal(f.shown.catalog.length,0);
  assert.equal((await f.api.open(id)).status,'denied');assert.equal(f.calls.length,2);
});
test('account and project transitions invalidate pending responses; a returning same UID needs fresh project selection',async()=>{
  const f=fixture({immediate:true});assert.equal(f.api.selectProject('project-1'),true);
  const old=f.api.open(id);f.emit({uid:'auth-2'});f.pending[0].resolve(record());assert.equal((await old).status,'ignored');
  assert.equal((await f.api.list('mine')).status,'denied');assert.equal(f.calls.length,1);
  assert.equal(f.api.selectProject('project-2'),true);const list=f.api.list('mine');assert.equal(f.calls[1].data.projectId,'project-2');
  f.api.selectProject(null);f.pending[1].resolve(page());assert.equal((await list).status,'ignored');assert.equal(f.shown.catalog.length,0);
  f.emit({uid:'auth-1'});assert.equal((await f.api.open(id)).status,'denied');assert.equal(f.calls.length,2);
});
test('live Auth change without observer, observer error and malformed UID fail closed before backend dispatch',async()=>{
  const f=fixture({immediate:true});f.api.selectProject('project-1');f.auth.currentUser={uid:'auth-2'};
  assert.equal((await f.api.list('mine')).status,'ignored');assert.equal(f.calls.length,0); // Live mismatch resets the in-flight generation.
  f.emit({uid:'auth-1'});f.api.selectProject('project-1');f.observerError();assert.equal((await f.api.open(id)).status,'denied');
  f.emit({uid:'bad/uid'});assert.equal(f.api.selectProject('project-1'),false);
  f.emit({uid:'auth-1'});assert.equal(f.api.selectProject('../project-1'),false);assert.equal(f.api.selectProject({id:'project-1'}),false);
  assert.equal(f.calls.length,0);
});
test('close invalidates reads, unsubscribes once, ignores late Auth callbacks and never restores backend access',async()=>{
  const f=fixture({immediate:true});f.api.selectProject('project-1');const read=f.api.open(id),late=f.callback();
  assert.equal(f.api.close(),true);assert.equal(f.api.close(),true);assert.deepEqual(f.counts(),{subscriptions:1,unsubscribes:1});
  f.pending[0].resolve(record());assert.equal((await read).status,'ignored');assert.equal(f.shown.record.length,0);
  f.auth.currentUser={uid:'auth-1'};late(f.auth.currentUser);assert.equal(f.api.selectProject('project-1'),false);
  f.shown.catalog.push('new owner view');f.shown.record.push('new owner detail');
  assert.equal((await f.api.list('mine')).status,'denied');assert.equal((await f.api.open(id)).status,'denied');
  assert.equal((await f.api.changeReviewer({})).status,'denied');
  assert.deepEqual(f.shown,{catalog:['new owner view'],record:['new owner detail']});assert.equal(f.calls.length,1);
});
test('clear failure and reentrant account changes cannot select or dispatch into an obsolete session',async()=>{
  const f=fixture({immediate:true});f.api.selectProject('project-1');f.failClear(true);
  assert.equal(f.api.selectProject('project-2'),false);assert.equal((await f.api.open(id)).status,'denied');assert.equal(f.calls.length,0);
  f.failClear(false);let once=true;f.hook(()=>{if(once){once=false;f.emit({uid:'auth-2'});}});
  assert.equal(f.api.selectProject('project-1'),false);assert.equal((await f.api.list('mine')).status,'denied');assert.equal(f.calls.length,0);
  f.hook(()=>{});assert.equal(f.api.selectProject('project-2'),true);
  f.mode('disabled');assert.equal((await f.api.open(id)).status,'denied');assert.equal(f.calls.length,0);
});
test('invalid registration/options remain fixed; source has no SDK initialization, tokens, role/email authority, persistence or automatic fetch',()=>{
  const f=fixture();assert.throws(()=>create({...f.options,actorUid:'injected'}),/^Error: FIELD_HISTORY_AUTH_BOUNDARY_UNAVAILABLE$/);
  assert.throws(()=>create({...f.options,onAuthStateChanged:()=>{throw Error('sensitive path/token');}}),/^Error: FIELD_HISTORY_AUTH_BOUNDARY_UNAVAILABLE$/);
  assert.throws(()=>create({...f.options,onAuthStateChanged:()=>null}),/^Error: FIELD_HISTORY_AUTH_BOUNDARY_UNAVAILABLE$/);
  const source=read('linked-field-history-auth-boundary.js');assert.doesNotMatch(source,/https?:|initializeApp\(|getIdToken\(|getFirestore\(|collection\(|collectionGroup\(|localStorage|sessionStorage/);
  assert.equal(f.calls.length,0);assert.equal(f.api.close(),true);
});
