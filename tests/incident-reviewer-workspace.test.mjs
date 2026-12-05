// Actual local browser controllers composed with synthetic callable/view ports.
// No external SDK, browser, token verification, emulator or network execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const code=name=>fs.readFileSync(new URL('../assets/js/'+name+'.js',import.meta.url),'utf8').replace(/^import .*;\r?\n/gm,'').replace('export function','function');
const history=new Function(code('linked-field-history-controller')+';return createLinkedFieldHistoryController;')();
const composition=new Function('createLinkedFieldHistoryController',code('linked-field-history-browser-composition')+';return createLinkedFieldHistoryBrowserComposition;')(history);
const status=new Function(code('incident-reviewer-status-controller')+';return createIncidentReviewerStatusController;')();
const create=new Function('createIncidentReviewerStatusController','createLinkedFieldHistoryBrowserComposition',code('incident-reviewer-workspace')+';return createIncidentReviewerWorkspace;')(status,composition);
const createView=new Function(code('incident-reviewer-status-dom-view')+';return createIncidentReviewerStatusDomView;')();
const request={projectId:'project-1',submissionId:'s_'+'1'.repeat(64),reviewerUid:'reviewer-1',correlationId:'lookup-correlation'};
const intent=action=>({action,correlationId:'change-correlation',idempotencyKey:'explicit-intent-'+action});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
function fixture(statusView=null){
  let context={actorUid:'admin-1',projectId:'project-1'},mode='enabled',view=null,state='absent',version=0;
  let lookup=null,mutation=null,clearHook=null,contextHook=null,renderHook=null;const calls=[];
  const options={getContext:()=>{contextHook?.();return context;},readActivationMode:()=>mode,
    statusView:statusView??{clear:()=>{view=null;clearHook?.();},render:value=>{view=value;renderHook?.();}},
    callables:{getIncidentReviewerAssignmentStatusV1:async body=>{calls.push(['lookup',body]);return lookup?lookup(body):{data:{state,version,correlationId:body.correlationId}};},
      changeIncidentReviewerV1:async body=>{calls.push(['change',body]);if(mutation)return mutation(body);
        assert.equal(body.expectedVersion,version);state=body.action==='grant'?'active':'revoked';version++;
        return {data:{status:'recorded',action:body.action,version,correlationId:body.correlationId}};}}};
  const workspace=create(options);
  return {workspace,calls,options,view:()=>view,context:v=>{context=v;},mode:v=>{mode=v;},lookup:v=>{lookup=v;},mutation:v=>{mutation=v;},
    onClear:v=>{clearHook=v;},onContext:v=>{contextHook=v;},onRender:v=>{renderHook=v;},state:(s,n)=>{state=s;version=n;}};
}
test('reviewer workspace uses audited status version for one explicit CAS action then requires another lookup',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal((await f.workspace.change(intent('grant'))).status,'denied');
  assert.equal(f.calls.length,0);assert.equal((await f.workspace.inspect(request)).status,'loaded');assert.equal(f.view().state,'absent');
  const grant=await f.workspace.change(intent('grant'));assert.deepEqual(grant,{status:'recorded',action:'grant',version:1,correlationId:'change-correlation'});
  assert.equal(f.calls[1][1].expectedVersion,0);assert.ok(Object.isFrozen(f.calls[1][1]));assert.equal(f.view(),null);
  assert.equal((await f.workspace.change(intent('revoke'))).status,'denied');assert.equal(f.calls.length,2);
  await f.workspace.inspect(request);assert.equal(f.view().version,1);
  assert.equal((await f.workspace.change(intent('revoke'))).version,2);assert.equal(f.calls[3][1].expectedVersion,1);
  await f.workspace.inspect(request);assert.equal(f.view().state,'revoked');assert.equal(f.view().version,2);
  assert.deepEqual(f.calls.map(c=>c[0]),['lookup','change','lookup','change','lookup']);
});
test('reviewer workspace denies self grants malformed intent disabled state and guessed version without mutation',async()=>{
  const f=fixture();await f.workspace.inspect({...request,reviewerUid:'admin-1'});
  assert.equal((await f.workspace.change(intent('grant'))).status,'denied');assert.equal(f.calls.length,1);
  for(const value of [{...intent('grant'),expectedVersion:0},{...intent('grant'),reviewerUid:'other'},
    {...intent('grant'),action:'approve'},{...intent('grant'),idempotencyKey:'short'},{...intent('grant'),actorUid:'other'}]){
    await f.workspace.inspect(request);const n=f.calls.length;assert.equal((await f.workspace.change(value)).status,'denied');assert.equal(f.calls.length,n);
  }
  await f.workspace.inspect(request);assert.equal((await f.workspace.change(intent('revoke'))).status,'denied');
  f.state('active',4);await f.workspace.inspect(request);assert.equal((await f.workspace.change(intent('grant'))).status,'denied');
  f.mode('disabled');const n=f.calls.length;assert.equal((await f.workspace.inspect(request)).status,'denied');assert.equal(f.calls.length,n);
});
test('reviewer workspace invalidates old lookup success and failure without clearing a newer account view',async()=>{
  for(const failed of [false,true]){
    const f=fixture(),pending=deferred();f.lookup(()=>pending.promise);const old=f.workspace.inspect(request);
    f.context({actorUid:'admin-2',projectId:'project-2'});f.workspace.reset();assert.equal(f.view(),null);
    f.lookup(null);const next={...request,projectId:'project-2'};await f.workspace.inspect(next);const shown=f.view();
    if(failed)pending.reject(Error('private account data'));else pending.resolve({data:{state:'active',version:99,correlationId:request.correlationId}});
    assert.equal((await old).status,'ignored');assert.equal(f.view(),shown);assert.equal(f.calls.length,2);
    await f.workspace.change(intent('grant'));assert.equal(f.calls[2][1].projectId,'project-2');
  }
});
test('reviewer workspace treats lost or malformed mutation replies as unconfirmed and never retries or assumes rollback',async()=>{
  for(const kind of ['failure','malformed','concurrent-version']){
    const f=fixture();await f.workspace.inspect(request);
    f.mutation(async()=>{if(kind==='malformed')return {data:{status:'recorded',action:'grant',version:999,correlationId:'change-correlation'}};
      throw Error(kind==='failure'?'committed response lost/private token':'server CAS conflict');});
    assert.equal((await f.workspace.change(intent('grant'))).status,'unconfirmed');assert.equal(f.view(),null);
    assert.equal((await f.workspace.change(intent('grant'))).status,'denied');assert.equal(f.calls.length,2);
    f.mutation(null);f.state('active',1);await f.workspace.inspect(request);assert.equal(f.view().version,1);
    assert.equal(f.calls.filter(c=>c[0]==='change').length,1);
  }
});
test('reviewer workspace ignores pending mutation after signout/project reset and preserves newer metadata',async()=>{
  for(const failure of [false,true]){
    const f=fixture();await f.workspace.inspect(request);const pending=deferred();f.mutation(()=>pending.promise);
    const old=f.workspace.change(intent('grant'));assert.equal(f.view(),null);
    f.context({actorUid:'admin-2',projectId:'project-2'});f.workspace.reset();f.lookup(null);await f.workspace.inspect({...request,projectId:'project-2'});const shown=f.view();
    if(failure)pending.reject(Error('private'));else pending.resolve({data:{status:'recorded',action:'grant',version:1,correlationId:'change-correlation'}});
    assert.equal((await old).status,'ignored');assert.equal(f.view(),shown);assert.equal(f.calls.length,3);
  }
});
test('reviewer workspace reentrant clear/context/render resets prevent stale dispatch and consume cached version',async()=>{
  for(const when of ['clear','context','render']){
    const f=fixture();let once=true;const hook=()=>{if(once){once=false;f.workspace.reset();}};
    f[when==='clear'?'onClear':when==='context'?'onContext':'onRender'](hook);
    assert.equal((await f.workspace.inspect(request)).status,'ignored');assert.equal(f.view(),null);
    assert.equal(f.calls.length,when==='render'?1:0);assert.equal((await f.workspace.change(intent('grant'))).status,'denied');
  }
  const f=fixture();await f.workspace.inspect(request);let once=true;f.onClear(()=>{if(once){once=false;f.workspace.reset();}});
  assert.equal((await f.workspace.change(intent('grant'))).status,'ignored');assert.equal(f.calls.length,1);
});
test('reviewer workspace rejects hostile responses and loses selection on account change or close without further requests',async()=>{
  const f=fixture();f.lookup(async()=>({data:{state:'active',version:1,correlationId:request.correlationId,payload:'private'}}));
  assert.equal((await f.workspace.inspect(request)).status,'denied');assert.equal(f.view(),null);
  f.lookup(null);await f.workspace.inspect(request);f.context({actorUid:'admin-2',projectId:'project-1'});
  assert.equal((await f.workspace.change(intent('grant'))).status,'denied');assert.equal(f.calls.length,2);
  f.workspace.close();const n=f.calls.length;assert.equal((await f.workspace.inspect(request)).status,'denied');
  assert.equal((await f.workspace.change(intent('grant'))).status,'denied');assert.equal(f.calls.length,n);
  for(const patch of [{readActivationMode:'enabled'},{extra:'authority'}])assert.throws(()=>create({...f.options,...patch}));
});

function dom(){
  class Node{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';this.handlers={};}
    set innerHTML(_value){throw Error('HTML parsing forbidden');}
    append(...nodes){this.children.push(...nodes);}
    replaceChildren(...nodes){this.children=nodes.flatMap(n=>n.tag==='#fragment'?n.children:[n]);}
    addEventListener(name,callback){this.handlers[name]=callback;}
    click(){this.handlers.click?.();}}
  const document={createElement:tag=>new Node(tag,document),createDocumentFragment:()=>new Node('#fragment',document)},root=new Node('section',document);
  const all=()=>{const out=[];function visit(n){out.push(n);n.children.forEach(visit);}visit(root);return out;};return {root,all};
}
const assignment=(state='absent',version=0)=>Object.freeze({state,version,correlationId:'lookup-correlation'});
test('reviewer text view exposes only minimal recorded metadata and consumes each explicit detached control once',()=>{
  const d=dom(),calls=[],view=createView({root:d.root,onAction:a=>calls.push(a)});
  view.render(assignment());const first=d.all().find(n=>n.tag==='button');assert.equal(calls.length,0);first.click();first.click();assert.deepEqual(calls,['grant']);
  view.render(assignment('active',2));const second=d.all().find(n=>n.tag==='button');first.click();assert.equal(calls.length,1);second.click();assert.deepEqual(calls,['grant','revoke']);
  view.render(assignment('revoked',3));const third=d.all().find(n=>n.tag==='button');view.clear();third.click();assert.equal(calls.length,2);
  assert.equal(d.root.children.length,0);assert.doesNotMatch(code('incident-reviewer-status-dom-view'),/innerHTML|insertAdjacentHTML|localStorage|fetch\(|console\./);
});
test('reviewer text view fails closed on malformed metadata and reentrant old DOM failure cannot erase newer content',()=>{
  const d=dom(),view=createView({root:d.root,onAction:()=>{throw Error('private provider');}});
  for(const v of [{...assignment()},assignment('absent',1),Object.freeze({...assignment(),payload:'private'}),assignment('<img>',0)]){
    assert.throws(()=>view.render(v),/^Error: INCIDENT_REVIEWER_STATUS_DISPLAY_UNAVAILABLE$/);assert.equal(d.root.children.length,0);}
  let once=true;
  const doc=d.root.ownerDocument,element=doc.createElement;doc.createElement=tag=>{
    if(once){once=false;view.render(assignment('active',7));throw Error('private stale DOM');}return element(tag);};
  assert.throws(()=>view.render(assignment()),/^Error: INCIDENT_REVIEWER_STATUS_DISPLAY_UNAVAILABLE$/);
  assert.ok(d.all().some(n=>n.textContent==='Version: 7'));assert.equal(d.all().find(n=>n.tag==='button').textContent,'Revoke reviewer access');
  assert.doesNotThrow(()=>d.all().find(n=>n.tag==='button').click());
});
test('reviewer text view initial clear and final replacement reentry preserve newer controls and invalidate stale intents',()=>{
  for(const phase of ['clear','replace']){
    const d=dom(),replace=d.root.replaceChildren.bind(d.root),calls=[];let view,once=true;
    d.root.replaceChildren=(...nodes)=>{replace(...nodes);if(once&&((phase==='clear'&&nodes.length===0)||(phase==='replace'&&nodes.length>0))){once=false;view.render(assignment('active',8));}};
    view=createView({root:d.root,onAction:a=>calls.push(a)});assert.throws(()=>view.render(assignment()),/^Error: INCIDENT_REVIEWER_STATUS_DISPLAY_UNAVAILABLE$/);
    assert.ok(d.all().some(n=>n.textContent==='Version: 8'));d.all().find(n=>n.tag==='button').click();assert.deepEqual(calls,['revoke']);
  }
});
test('reviewer actual workspace and text controls compose explicit lookup grant refreshed lookup revoke and reset without auto requests',async()=>{
  const d=dom();let f,pending;
  const view=createView({root:d.root,onAction:action=>{pending=f.workspace.change(intent(action));return pending;}});f=fixture(view);
  await f.workspace.inspect(request);const grant=d.all().find(n=>n.tag==='button');assert.equal(grant.textContent,'Grant reviewer access');
  grant.click();grant.click();assert.equal((await pending).version,1);assert.equal(d.root.children.length,0);assert.equal(f.calls.length,2);
  await f.workspace.inspect(request);const revoke=d.all().find(n=>n.tag==='button');assert.equal(revoke.textContent,'Revoke reviewer access');
  revoke.click();assert.equal((await pending).version,2);assert.equal(f.calls.length,4);
  await f.workspace.inspect(request);const detached=d.all().find(n=>n.tag==='button');f.workspace.reset();detached.click();assert.equal(f.calls.length,5);assert.equal(d.root.children.length,0);
});
