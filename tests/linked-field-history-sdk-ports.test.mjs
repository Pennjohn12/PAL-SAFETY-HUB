// Dependency-free injected Web SDK ports, not real SDK/network/page execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
const compile=(source,name,keys=[],values=[])=>new Function(...keys,source.replace(/^import[^\n]*\n/gm,'').replace('export function','function')+';return '+name+';')(...values);
const create=compile(read('linked-field-history-sdk-ports.js'),'createLinkedFieldHistorySdkPorts');
const names=['listLinkedEmployeeFieldHistoryV1','getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1'];
const fixed=/^Error: FIELD_HISTORY_SDK_TRANSPORT_UNAVAILABLE$/;
function fixture(){
  const app={options:{projectId:'pal-safety-hub-staging'}},functions={},bindings=[],calls=[],pending=[];let mode='enabled';
  const options={app,getFunctions:(a,region)=>{bindings.push({app:a,region});return functions;},
    httpsCallable:(f,name)=>{assert.equal(f,functions);bindings.push(name);return request=>{calls.push({name,request});return new Promise((resolve,reject)=>pending.push({resolve,reject}));};},
    readActivationMode:()=>mode};
  return {options,app,bindings,calls,pending,mode:value=>{mode=value;}};
}
test('SDK routing binds exactly three central Staging callables once, performs no request until explicit invocation and preserves the response envelope',async()=>{
  const f=fixture(),ports=create(f.options);assert.deepEqual(Object.keys(ports),names);assert.ok(Object.isFrozen(ports));
  assert.deepEqual(f.bindings,[{app:f.app,region:'us-central1'},...names]);assert.equal(f.calls.length,0);
  f.options.httpsCallable=()=>{throw Error('replaced factory');};
  const request=Object.freeze({projectId:'project-1',scope:'mine',after:null}),result={data:{scope:'mine',items:[],nextAfter:null}};
  const promise=ports.listLinkedEmployeeFieldHistoryV1(request);assert.equal(f.calls[0].request,request);f.pending[0].resolve(result);
  assert.equal(await promise,result);assert.equal(f.calls.length,1);assert.equal(f.bindings.length,4);
});
test('disabled, Production, demo, unknown project and authority-shaped options stop before any SDK factory',()=>{
  for(const projectId of ['pal-safety-hub','demo-pal-field','unknown',null]){
    const f=fixture();f.app.options.projectId=projectId;assert.throws(()=>create(f.options),fixed);assert.equal(f.bindings.length,0);
  }
  const f=fixture();f.mode('disabled');assert.throws(()=>create(f.options),fixed);assert.equal(f.bindings.length,0);
  assert.throws(()=>create({...f.options,actorUid:'injected'}),fixed);
  assert.throws(()=>create({...f.options,getFunctions:null}),fixed);
});
test('activation/project drift before dispatch or after response denies without retry or exposing provider text',async()=>{
  for(const mutate of [f=>f.mode('disabled'),f=>{f.app.options.projectId='pal-safety-hub';}]){
    const f=fixture(),ports=create(f.options);mutate(f);await assert.rejects(ports.getLinkedEmployeeFieldRecordV1({}),fixed);assert.equal(f.calls.length,0);
    const g=fixture(),fresh=create(g.options),promise=fresh.changeIncidentReviewerV1({idempotencyKey:'unchanged-key'});
    mutate(g);g.pending[0].resolve({data:{status:'recorded'}});await assert.rejects(promise,fixed);assert.equal(g.calls.length,1);
  }
  const f=fixture(),ports=create(f.options),promise=ports.changeIncidentReviewerV1({idempotencyKey:'original-key'});
  f.pending[0].reject(Error('private token/email/path'));await assert.rejects(promise,fixed);
  assert.equal(f.calls.length,1);assert.equal(f.calls[0].request.idempotencyKey,'original-key');
});
test('registration/getter/reentrant mode errors remain fixed with no SDK init, Firestore, credential, persistence or legacy fallback',()=>{
  const f=fixture();assert.throws(()=>create({...f.options,getFunctions:()=>{throw Error('private SDK path');}}),fixed);
  assert.throws(()=>create({...f.options,httpsCallable:()=>null}),fixed);
  assert.throws(()=>create({...f.options,httpsCallable:()=>{f.mode('disabled');return ()=>{};}}),fixed);assert.equal(f.calls.length,0);
  const g=fixture();Object.defineProperty(g.app,'options',{get(){throw Error('private app config');}});assert.throws(()=>create(g.options),fixed);
  const source=read('linked-field-history-sdk-ports.js');assert.doesNotMatch(source,/import |initializeApp\(|getIdToken\(|getFirestore\(|collection\(|fetch\(|localStorage|sessionStorage/);
});
test('actual SDK-port/auth/workspace composition clears a pending incident at signout and sends no browser actor authority',async()=>{
  const record=compile(read('linked-field-history-controller.js'),'createLinkedFieldHistoryController');
  const detail=compile(read('linked-field-history-browser-composition.js'),'createLinkedFieldHistoryBrowserComposition',['createLinkedFieldHistoryController'],[record]);
  const catalog=compile(read('linked-field-history-catalog-controller.js'),'createLinkedFieldHistoryCatalogController');
  const workspace=compile(read('linked-field-history-workspace.js'),'createLinkedFieldHistoryWorkspace',
    ['createLinkedFieldHistoryBrowserComposition','createLinkedFieldHistoryCatalogController'],[detail,catalog]);
  const boundary=compile(read('linked-field-history-auth-boundary.js'),'createLinkedFieldHistoryAuthBoundary',['createLinkedFieldHistoryWorkspace'],[workspace]);
  const f=fixture(),auth={currentUser:{uid:'auth-1'}},shown=[];let observer;
  const api=boundary({auth,onAuthStateChanged:(_a,next)=>{observer=next;next(auth.currentUser);return ()=>{};},callables:create(f.options),
    catalogView:{render:p=>shown.push(p),clear:()=>{shown.length=0;}},recordView:{render:r=>shown.push(r),clear:()=>{shown.length=0;}},readActivationMode:()=> 'enabled'});
  assert.equal(api.selectProject('project-1'),true);const list=api.list('mine');f.pending[0].resolve({data:{scope:'mine',items:[],nextAfter:null}});
  assert.equal((await list).status,'loaded');assert.equal(shown.length,1);
  const id='s_'+'1'.repeat(64),open=api.open(id);auth.currentUser=null;observer(null);
  f.pending[1].resolve({data:{id,formKey:'incident-report',status:'needs-review',createdAt:{seconds:100,nanoseconds:0},documentData:{incident_description:'Synthetic private'}}});
  assert.equal((await open).status,'ignored');assert.equal(shown.length,0);
  assert.deepEqual(f.calls.map(c=>c.request),[{projectId:'project-1',scope:'mine',after:null},{projectId:'project-1',submissionId:id}]);
  assert.equal(api.close(),true);
});
