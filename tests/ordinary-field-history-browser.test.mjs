import test from 'node:test';
import assert from 'node:assert/strict';
import {createOrdinaryFieldHistory,createOrdinaryFieldHistoryDomView,PAL_ORDINARY_FIELD_HISTORY_MODE} from '../assets/js/ordinary-field-history.js';
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return{promise,resolve,reject};};
const metadata=(id='record',extra={})=>({id,projectId:'p',collection:'fieldForms',formKey:'harness-checklist',formTitle:'Harness',submittedAt:'2026-10-26',...extra});
function fixture({mode='enabled',project='pal-safety-hub-staging',stopFailure=false}={}){
  const auth={currentUser:{uid:'A'}},calls=[],bindings=[],states=[];let observer=null,errorObserver=null,currentMode=mode;
  const view={clear:()=>states.push('clear'),unavailable:()=>states.push('unavailable'),renderList:(rows,cursor)=>states.push({rows,cursor}),renderRecord:row=>states.push({row})};
  const controller=createOrdinaryFieldHistory({app:{options:{projectId:project}},auth,view,readActivationMode:()=>currentMode,
    getFunctions:(_app,region)=>{bindings.push(region);return{};},httpsCallable:(_functions,name)=>{bindings.push(name);return data=>{const d=deferred();calls.push({name,data,...d});return d.promise;};},
    onAuthStateChanged:(_auth,fn,error)=>{observer=fn;errorObserver=error;fn(auth.currentUser);return()=>{bindings.push('closed');if(stopFailure)throw Error('private unsubscribe');};}});
  return{controller,auth,view,calls,bindings,states,setMode:v=>currentMode=v,
    change:uid=>{auth.currentUser=uid?{uid}:null;observer?.(auth.currentUser);},error:()=>errorObserver?.()};
}
const project={scope:'project',projectId:'p',collection:'fieldForms'};

test('literal disabled/Production/unknown routes bind no SDK observer or request and construction never fetches',async()=>{
  assert.equal(PAL_ORDINARY_FIELD_HISTORY_MODE,'disabled');
  for(const options of [{mode:'disabled'},{project:'pal-safety-hub'},{project:'unknown'}]){
    const f=fixture(options);assert.equal(f.controller.select(project),false);await f.controller.list();
    assert.equal(f.bindings.length,0);assert.equal(f.calls.length,0);
  }
  const enabled=fixture();assert.equal(enabled.calls.length,0);assert.deepEqual(enabled.bindings,['us-central1','listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1']);
});

test('explicit selection/list/detail send only exact selectors and never automatically fetch a page or record',async()=>{
  const f=fixture();assert.equal(f.controller.select(project),true);assert.equal(f.calls.length,0);
  let run=f.controller.list();assert.deepEqual(f.calls[0].data,{...project,cursor:null});
  f.calls[0].resolve({data:{items:[metadata()],nextCursor:'opaque'}});assert.equal((await run).status,'loaded');assert.equal(f.calls.length,1);
  run=f.controller.open({projectId:'p',collection:'fieldForms',id:'record'});
  f.calls[1].resolve({data:{...metadata(),documentData:{notes:'<script>literal</script>'}}});assert.equal((await run).status,'loaded');
  assert.equal(f.states.at(-1).row.documentData.notes,'<script>literal</script>');assert.equal(f.calls.length,2);
});

test('Auth switch and obsolete success/failure preserve newer account content without retry or selection carryover',async()=>{
  for(const failure of [false,true]){
    const f=fixture();f.controller.select(project);const old=f.controller.list();f.change(null);f.change('B');
    assert.equal(f.states.at(-1),'clear');await f.controller.list();assert.equal(f.calls.length,1);
    f.controller.select(project);const current=f.controller.list();f.calls[1].resolve({data:{items:[metadata('B')],nextCursor:null}});await current;
    const view=f.states.at(-1);
    if(failure)f.calls[0].reject(Error('PRIVATE provider'));else f.calls[0].resolve({data:{items:[metadata('A')],nextCursor:null}});
    assert.equal((await old).status,'unavailable');assert.equal(f.states.at(-1),view);assert.equal(f.calls.length,2);
  }
});

test('retired ordinary-history controller cannot erase a replacement view or repeat unsubscribe',async()=>{
  const f=fixture();f.controller.select(project);const pending=f.controller.list();
  const closed=f.controller.close();
  const replacement={row:{owner:'new account view'}};f.states.push(replacement);
  assert.equal((await f.controller.list()).status,'unavailable');
  assert.equal((await f.controller.open({projectId:'p',collection:'fieldForms',id:'record'})).status,'unavailable');
  f.controller.reset();assert.equal(f.controller.select(project),false);
  const closedAgain=f.controller.close();
  f.change('B');f.error();
  f.calls[0].resolve({data:{items:[metadata('late-A')],nextCursor:null}});
  assert.equal((await pending).status,'unavailable');
  assert.equal(f.states.at(-1),replacement);assert.equal(f.calls.length,1);
  assert.equal(f.bindings.filter(v=>v==='closed').length,1);
  assert.equal(closed,true);assert.equal(closedAgain,true);assert.equal(f.controller.reset(),false);
});

test('failed clear or unsubscribe never reports successful retirement and a stale reset cannot erase reentrant selection',async()=>{
  const f=fixture();f.controller.select(project);
  f.view.clear=()=>{throw Error('private DOM failure');};
  assert.equal(f.controller.reset(),false);assert.equal(f.controller.select(project),false);
  await f.controller.list();assert.equal(f.calls.length,0);
  assert.equal(f.controller.close(),false);assert.equal(f.controller.close(),false);
  assert.equal(f.bindings.filter(v=>v==='closed').length,1);
  const changed=fixture();changed.view.clear=()=>{throw Error('private DOM failure');};changed.change('B');
  changed.view.clear=()=>{};assert.equal(changed.controller.select(project),false);
  await changed.controller.list();assert.equal(changed.calls.length,0);changed.controller.close();
  const failedStop=fixture({stopFailure:true});
  assert.equal(failedStop.controller.close(),false);assert.equal(failedStop.controller.close(),false);
  assert.equal(failedStop.bindings.filter(v=>v==='closed').length,1);
  const g=fixture();let once=true;
  g.view.clear=()=>{if(once){once=false;g.controller.select(project);}};
  assert.equal(g.controller.reset(),false);
  const run=g.controller.list();assert.equal(g.calls.length,1);
  g.calls[0].resolve({data:{items:[metadata()],nextCursor:null}});assert.equal((await run).status,'loaded');
});

test('live account/mode changes during rendering cannot report loaded or leave old private content',async()=>{
  for(const change of ['auth','mode','reset']){
    const f=fixture();f.controller.select(project);f.view.renderRecord=()=>{
      if(change==='auth')f.auth.currentUser={uid:'B'};else if(change==='mode')f.setMode('disabled');else f.controller.reset();
    };
    const run=f.controller.open({id:'record',projectId:'p',collection:'fieldForms'});
    f.calls[0].resolve({data:{...metadata(),documentData:{notes:'private'}}});assert.equal((await run).status,'unavailable');
    assert.equal(f.states.at(-1),change==='reset'?'clear':'unavailable');
  }
});

test('malformed/private replies, current failures, wrong selectors and observer errors fail fixed with no fallback',async()=>{
  for(const reply of [{items:[{...metadata(),documentData:{private:'not metadata'}}],nextCursor:null},
    {items:[metadata('s_'+'a'.repeat(64))],nextCursor:null},{items:[metadata('ordinary',{formKey:'incident-report'})],nextCursor:null}]){
    const f=fixture();f.controller.select(project);const run=f.controller.list();f.calls[0].resolve({data:reply});
    assert.equal((await run).status,'unavailable');assert.equal(f.states.at(-1),'unavailable');assert.equal(f.calls.length,1);
  }
  const f=fixture();f.controller.select(project);const run=f.controller.list();f.calls[0].reject(Error('PRIVATE provider'));
  await run;assert.equal(f.states.at(-1),'unavailable');assert.equal(f.calls.length,1);
  f.controller.select(project);await f.controller.open({projectId:'other',collection:'fieldForms',id:'r'});assert.equal(f.calls.length,1);
  f.error();assert.equal(f.states.at(-1),'clear');
});

function dom(){
  let callback=null;
  const document={createElement:tag=>{callback?.(tag);return node(tag);}};
  function node(tag){return{tag,ownerDocument:document,children:[],textContent:'',appendChild(child){this.children.push(child);},
    replaceChildren(...children){this.children=children;}};}
  return{root:node('root'),onCreate:fn=>callback=fn};
}
test('actual text-only view consumes clicks and invalidates detached record/pagination controls; reentry preserves newer view',()=>{
  const d=dom(),calls=[];const view=createOrdinaryFieldHistoryDomView({root:d.root,onOpen:v=>calls.push(v),onMore:v=>calls.push(v)});
  view.renderList([metadata('r',{formTitle:'<img src=x onerror=bad>'})],'opaque');
  const block=d.root.children[0],record=block.children[1],more=block.children[2];
  assert.equal(record.textContent,'<img src=x onerror=bad>');assert.equal(Object.hasOwn(record,'innerHTML'),false);
  record.onclick();record.onclick();assert.equal(calls.length,1);view.clear();more.onclick();assert.equal(calls.length,1);
  let entered=false;d.onCreate(()=>{if(!entered){entered=true;view.renderRecord({...metadata('new'),documentData:{notes:'newer'}});}});
  view.renderList([metadata('old')],null);assert.equal(d.root.children[0].children[1].textContent,JSON.stringify({notes:'newer'},null,2));
});

test('older DOM construction failure after newer render cannot erase that view or report loaded',async()=>{
  const d=dom(),f=fixture(),view=createOrdinaryFieldHistoryDomView({root:d.root,onOpen:()=>{},onMore:()=>{}});
  f.view.renderList=(...args)=>view.renderList(...args);f.view.clear=()=>view.clear();f.view.unavailable=()=>view.unavailable();
  f.controller.select(project);let entered=false;
  d.onCreate(()=>{if(!entered){entered=true;view.renderRecord({...metadata('new'),documentData:{notes:'newer'}});throw Error('PRIVATE');}});
  const run=f.controller.list();f.calls[0].resolve({data:{items:[metadata('old')],nextCursor:null}});
  assert.equal((await run).status,'stale');assert.equal(d.root.children[0].children[1].textContent,JSON.stringify({notes:'newer'},null,2));
});
