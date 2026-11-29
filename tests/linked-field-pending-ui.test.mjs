import test from 'node:test';
import assert from 'node:assert/strict';
import {pendingUiDomFixture as dom} from './helpers/linked-field-pending-dom-fixture.mjs';
import {createLinkedFieldPendingController} from '../assets/js/linked-field-pending-controller.js';
import {createLinkedFieldPendingDomView} from '../assets/js/linked-field-pending-dom-view.js';
// Synthetic workspace and DOM only; no browser/Auth/SDK/backend qualification.
const form='harness-checklist',id=n=>'p_'+n.toString(16).padStart(64,'0');
const entry=()=>({version:'canonical-inspection-pending-v1',actorUid:'A',request:{
  projectId:'project-1',formType:form,boundedFormPayload:{signature:'PRIVATE SIGNATURE'},
  correlationId:'correlation-123',idempotencyKey:'operation-key-123'}});
const page=(count=1,start=1)=>({items:Array.from({length:count},(_,i)=>({
  pendingId:id(start+i),formType:form,createdAt:{seconds:1,nanoseconds:0}
})),nextAfter:count===20?id(start+19):null});
const confirmed=()=>({status:'confirmed',result:{status:'completed',
  submissionId:'s_'+'a'.repeat(64),correlationId:'correlation-123'}});
function fixture(){
  const d=dom(),calls=[],hooks={};let observed={actorUid:'A',projectId:'project-1',
    formType:form,activation:'enabled',revision:0},display;
  const workspace={
    selectInspection(v){calls.push(['select',v]);return hooks.select?hooks.select(v):true;},
    list(v){calls.push(['list',v]);return hooks.list?hooks.list(v):Promise.resolve(page());},
    open(v){calls.push(['open',v]);return hooks.open?hooks.open(v):Promise.resolve(entry());},
    confirm(v){calls.push(['confirm',v]);return hooks.confirm?hooks.confirm(v):Promise.resolve(confirmed());},
    close(){calls.push(['close']);return true;}
  };
  const view=createLinkedFieldPendingDomView(d.root);
  const c=createLinkedFieldPendingController({workspace,
    getContext(){return hooks.context?hooks.context(observed):observed;},
    clear(guard,commit,failure){if(hooks.clear)hooks.clear();return view.clear(guard,commit,failure);},
    render(v,guard,commit,failure){display=v;if(hooks.render)hooks.render(v);return view.render(v,guard,commit,failure);}
  });
  return {c,d,calls,hooks,display:()=>display,
    set(p){observed={...observed,...p,revision:observed.revision+1};},
    transition(p){this.set(p);c.reset();return c.selectInspection();},
    rpc:()=>calls.filter(([k])=>['list','open','confirm'].includes(k))};
}
test('explicit list/page/open/confirm; exact copied request; no payload rendering or automatic RPC',async()=>{
  const f=fixture();assert.equal(f.rpc().length,0);assert.equal(f.c.selectInspection(),true);
  assert.equal(f.rpc().length,0);
  f.hooks.list=after=>Promise.resolve(after===null?page(20):page(1,21));
  assert.equal((await f.c.list()).status,'needs-verification');
  await f.c.next();assert.equal(f.rpc()[1][1],id(20));
  const original=entry();f.hooks.open=()=>Promise.resolve(original);
  await f.c.open(id(21));original.request.boundedFormPayload.signature='CHANGED';
  assert.equal((await f.c.confirm()).status,'confirmed');
  assert.equal(f.rpc().at(-1)[1].boundedFormPayload.signature,'PRIVATE SIGNATURE');
  assert.match(f.d.text(),/Confirmed submission/);
  assert.doesNotMatch(f.d.text(),/PRIVATE|CHANGED|correlation-123|operation-key-123/);
  assert.deepEqual(f.rpc().map(([k])=>k),['list','list','open','confirm']);
});
test('lost, denied, absent and malformed replies preserve uncertainty',async()=>{
  for(const kind of ['list','open','confirm']){
    for(const bad of [null,{status:'denied'},{status:'confirmed'},new Error('PRIVATE provider')]){
      const f=fixture();f.c.selectInspection();await f.c.list();
      if(kind==='confirm')await f.c.open(id(1));
      f.hooks[kind]=()=>bad instanceof Error?Promise.reject(bad):Promise.resolve(bad);
      const r=await f.c[kind](kind==='open'?id(1):undefined);
      assert.equal(r.status,'needs-verification');
      assert.match(f.d.text(),/Needs verification/);assert.doesNotMatch(f.d.text(),/PRIVATE provider|Confirmed submission/);
    }
  }
});
test('bounded sorted metadata and exact requests reject corrupt data',async()=>{
  const badPages=[
    {...page(),extra:1},page(21),
    {items:[...page().items,...page().items],nextAfter:null},
    {...page(),nextAfter:id(1)},
    {items:[{...page().items[0],createdAt:{seconds:-1,nanoseconds:0}}],nextAfter:null},
    {items:[{...page().items[0],formType:'incident-report'}],nextAfter:null}
  ];
  for(const bad of badPages){
    const f=fixture();f.c.selectInspection();f.hooks.list=()=>Promise.resolve(bad);
    await f.c.list();assert.equal(f.d.buttons('Open saved request').length,0);
  }
  for(const mutate of [e=>e.actorUid='B',e=>e.request.projectId='other',
    e=>e.request.formType='incident-report',e=>e.request.extra='PRIVATE',
    e=>Object.defineProperty(e.request,'boundedFormPayload',{get(){throw Error('PRIVATE');}})]){
    const f=fixture();f.c.selectInspection();await f.c.list();const e=entry();mutate(e);
    f.hooks.open=()=>Promise.resolve(e);await f.c.open(id(1));
    assert.equal(f.d.buttons('Verify opened request').length,0);
  }
});
test('pending success/failure across every lifecycle transition cannot replace or unlock newer work',async()=>{
  for(const kind of ['list','open','confirm'])for(const reject of [false,true])
    for(const change of ['account','signout','aba','project','form','activation','reset','close']){
      const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
      const old=Promise.withResolvers();f.hooks[kind]=()=>old.promise;
      const pending=f.c[kind](kind==='open'?id(1):undefined);
      if(change==='close')f.c.close();
      else{
        if(change==='account')f.set({actorUid:'B'});
        if(change==='signout')f.set({actorUid:null});
        if(change==='aba'){f.set({actorUid:'B'});f.c.reset();f.set({actorUid:'A'});}
        if(change==='project')f.set({projectId:'project-2'});
        if(change==='form')f.set({formType:'ppe-inspection-checklist'});
        if(change==='activation')f.set({activation:'disabled'});
        f.c.reset();f.c.selectInspection();
      }
      const newer=Promise.withResolvers();f.hooks.list=()=>newer.promise;
      const newerPending=f.c.list(),before=f.d.text();
      if(reject)old.reject(Error('PRIVATE'));else old.resolve(kind==='list'?page():kind==='open'?entry():confirmed());
      assert.equal((await pending).status,'ignored');assert.equal(f.d.text(),before);
      const count=f.rpc().length;await f.c.list();assert.equal(f.rpc().length,count);
      newer.resolve(page());await newerPending;
    }
});
test('revision detects A-B-A even if host delays reset; clear retires stale state',async()=>{
  const f=fixture();f.c.selectInspection();const gate=Promise.withResolvers();
  f.hooks.list=()=>gate.promise;const p=f.c.list();
  f.set({actorUid:'B'});f.set({actorUid:'A'});gate.resolve(page());
  assert.equal((await p).status,'ignored');assert.equal(f.d.text(),'');
});
test('detached record, pagination and confirmation controls cannot dispatch',async()=>{
  const f=fixture();f.c.selectInspection();f.hooks.list=()=>Promise.resolve(page(20));
  await f.c.list();const record=f.d.buttons('Open saved request')[0],next=f.d.buttons('More saved requests')[0];
  await f.c.open(id(1));const confirm=f.d.buttons('Verify opened request')[0];
  f.transition({actorUid:'B'});const count=f.rpc().length;
  record.click();next.click();confirm.click();assert.equal(f.rpc().length,count);
});
test('duplicate actions and old completions do not create concurrent dispatch',async()=>{
  const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
  const gate=Promise.withResolvers();f.hooks.confirm=()=>gate.promise;
  const button=f.d.buttons('Verify opened request')[0];button.click();button.click();
  assert.equal((await f.c.confirm()).status,'busy');
  assert.equal(f.rpc().filter(([k])=>k==='confirm').length,1);
  gate.resolve(confirmed());await new Promise(resolve=>queueMicrotask(resolve));
  assert.equal(f.c.close(),true);assert.equal(f.c.close(),true);
  assert.equal(f.calls.filter(([k])=>k==='close').length,1);
});
test('initial clear, context and workspace selection reentry cannot dispatch obsolete actions',async()=>{
  for(const point of ['clear','context','select']){
    const f=fixture();let once=true;
    f.hooks[point]=value=>{
      if(once){once=false;f.set({actorUid:'B'});f.c.reset();f.c.selectInspection();}
      return point==='context'?value:true;
    };
    f.c.selectInspection();assert.equal(f.rpc().length,0);
    assert.doesNotMatch(f.d.text(),/PRIVATE/);
  }
});
test('DOM construction/replacement reentry and old throws preserve newest view',async()=>{
  for(const point of ['create','text','append','listen','replace','afterReplace'])for(const throws of [false,true]){
    const f=fixture();f.c.selectInspection();let fired=false;
    f.d.hooks[point]=()=>{
      if(fired)return;fired=true;
      f.transition({actorUid:'B'});
      if(throws)throw Error('PRIVATE old DOM');
    };
    await f.c.list();
    assert.equal(fired,true);assert.match(f.d.text(),/Saved inspection requests/);
    assert.equal(f.d.buttons('Open saved request').length,0);
    assert.doesNotMatch(f.d.text(),/PRIVATE/);assert.equal(f.rpc().length,0);
  }
});
test('materialization callback retires old reply before commit',async()=>{
  const f=fixture();f.c.selectInspection();
  const bad=new Proxy(page(),{ownKeys(t){f.transition({actorUid:'B'});return Reflect.ownKeys(t);}});
  f.hooks.list=()=>Promise.resolve(bad);
  assert.equal((await f.c.list()).status,'ignored');
  assert.equal(f.d.buttons('Open saved request').length,0);
});
test('obsolete clear after nested selection leaves newer buttons usable',async()=>{
  const f=fixture();let once=true;
  f.hooks.clear=()=>{
    if(once){once=false;f.set({actorUid:'B'});f.c.selectInspection();}
  };
  f.c.selectInspection();
  const button=f.d.buttons('List saved requests')[0];assert.ok(button);
  button.click();assert.equal(f.rpc().length,1);
  await new Promise(resolve=>queueMicrotask(resolve));
});
test('response-time DOM reentry and old throws cannot erase newer content',async()=>{
  for(const point of ['create','text','append','listen','replace','afterReplace'])for(const throws of [false,true]){
    const f=fixture();f.c.selectInspection();const gate=Promise.withResolvers();
    f.hooks.list=()=>gate.promise;const pending=f.c.list();let fired=false;
    f.d.hooks[point]=()=>{
      if(fired)return;fired=true;f.transition({actorUid:'B'});
      if(throws)throw Error('PRIVATE response DOM');
    };
    gate.resolve(page());assert.equal((await pending).status,'ignored');
    assert.match(f.d.text(),/Saved inspection requests/);
    assert.equal(f.d.buttons('Open saved request').length,0);
    f.d.buttons('List saved requests')[0].click();assert.equal(f.rpc().length,2);
    await new Promise(resolve=>queueMicrotask(resolve));
  }
});
test('context reentry and reply getters cannot confirm an obsolete request',async()=>{
  const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
  let getterCalls=0;
  f.hooks.confirm=()=>Promise.resolve(Object.defineProperty({},'status',{
    enumerable:true,get(){getterCalls++;return 'confirmed';}}));
  assert.equal((await f.c.confirm()).status,'needs-verification');assert.equal(getterCalls,0);
  const old=f.d.buttons('Verify opened request')[0];let once=true;
  f.hooks.context=value=>{
    if(once){once=false;f.transition({actorUid:'B'});}
    return value;
  };
  const count=f.rpc().length;old.click();assert.equal(f.rpc().length,count);
});
test('throwing clear blocks selection and RPC until explicit successful reset',async()=>{
  for(const persistent of [false,true]){
    const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
    const old=f.d.buttons('Verify opened request')[0];let failures=0;
    f.hooks.clear=()=>{if(persistent||failures++===0)throw Error('PRIVATE clear');};
    assert.equal(f.c.selectInspection(),false);const count=f.rpc().length;
    assert.equal((await f.c.list()).status,'ignored');old.click();
    assert.equal(f.c.selectInspection(),false);assert.equal(f.rpc().length,count);
    if(persistent)assert.equal(f.c.reset(),false);
    delete f.hooks.clear;
    assert.equal(f.c.reset(),true);assert.equal(f.d.text(),'');
    assert.equal(f.c.selectInspection(),true);await f.c.list();
    assert.equal(f.rpc().length,count+1);
  }
});
test('persistent and one-shot replacement failure never report a committed view',async()=>{
  for(const persistent of [false,true])for(const timing of ['clear','busy','reply']){
    const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
    const old=f.d.buttons('Verify opened request')[0],gate=Promise.withResolvers();
    let pending;
    if(timing==='reply'){f.hooks.confirm=()=>gate.promise;pending=f.c.confirm();}
    let failures=0;
    f.d.hooks.replace=()=>{if(persistent||failures++===0)throw Error('PRIVATE replace');};
    const count=f.rpc().length;
    if(timing==='clear')assert.equal(f.c.reset(),false);
    else if(timing==='busy')assert.equal((await f.c.confirm()).status,'ignored');
    else{gate.resolve(confirmed());assert.equal((await pending).status,'ignored');}
    assert.doesNotMatch(f.d.text(),/Confirmed submission|PRIVATE replace/);
    old.click();await f.c.list();await f.c.confirm();
    assert.equal(f.rpc().length,count);assert.equal(f.c.selectInspection(),false);
    if(persistent)assert.equal(f.c.reset(),false);
    delete f.d.hooks.replace;
    assert.equal(f.c.reset(),true);assert.equal(f.d.text(),'');
    assert.equal(f.c.selectInspection(),true);await f.c.list();
    assert.equal(f.rpc().length,count+1);
  }
});
test('render callback failure blocks dispatch and deferred failure retires newer controls',async()=>{
  for(const deferred of [false,true]){
    const f=fixture();f.c.selectInspection();let once=true;
    if(deferred){
      f.d.hooks.create=()=>{
        if(!once)return;once=false;
        f.transition({actorUid:'B'});
        f.d.hooks.replace=()=>{throw Error('PRIVATE queued');};
      };
    }else f.hooks.render=()=>{throw Error('PRIVATE render');};
    assert.equal((await f.c.list()).status,'ignored');
    const count=f.rpc().length;await f.c.list();assert.equal(f.rpc().length,count);
    assert.equal(f.c.selectInspection(),false);
    delete f.hooks.render;delete f.d.hooks.replace;delete f.d.hooks.create;
    assert.equal(f.c.reset(),true);assert.equal(f.c.selectInspection(),true);
  }
});
test('reset/revision A-B-A and reentrant disposal cannot resurrect controls',async()=>{
  for(const point of ['clear','create','replace']){
    const f=fixture();f.c.selectInspection();await f.c.list();await f.c.open(id(1));
    const old=f.d.buttons('Verify opened request')[0];let once=true;
    const dispose=()=>{
      if(!once)return;once=false;
      f.c.close();f.c.close();
    };
    if(point==='clear')f.hooks.clear=dispose;else f.d.hooks[point]=dispose;
    f.c.selectInspection();const count=f.rpc().length;
    old.click();await f.c.list();assert.equal(f.rpc().length,count);
    assert.equal(f.c.selectInspection(),false);assert.equal(f.c.reset(),false);
    assert.equal(f.calls.filter(([k])=>k==='close').length,1);
    assert.equal(f.d.text(),'');
  }
  const f=fixture();f.c.selectInspection();const gate=Promise.withResolvers();
  f.hooks.list=()=>gate.promise;const pending=f.c.list();
  f.transition({actorUid:'B'});f.transition({actorUid:'A'});
  gate.resolve(page());assert.equal((await pending).status,'ignored');
  assert.equal(f.d.buttons('Open saved request').length,0);
});
