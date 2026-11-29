import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
function load(name){let source=fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\r?\n/gm,(_l,n,file)=>{const dep=load(file);for(const k of n.split(',').map(k=>k.trim())){keys.push(k);values.push(dep[k]);}return '';});
  const names=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  return new Function(...keys,source.replace(/export (function|const) /g,'$1 ')+';return {'+names.join(',')+'};')(...values);}
const {createDailySafetyProjectPanel:create}=load('daily-safety-project-panel.js');
class Element{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';this.value='';this.events={};this.disabled=false;this.attrs={};}
  setAttribute(k,v){this.attrs[k]=v;}append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=nodes;}
  addEventListener(name,fn){this.events[name]=fn;}click(){this.events.click?.();}change(){this.events.change?.();}}
async function settle(){for(let i=0;i<15;i++)await new Promise(r=>setImmediate(r));}
function harness({deferredAuth=false}={}){const f=completionCurrentFixture(),doc={createElement:tag=>new Element(tag,doc)},root=new Element('root',doc);
  const auth={currentUser:{uid:f.f.author}},callbacks=new Set(),calls=[],authQueue=[];let contextChange,mode='enabled',generation=0,ids=0,stopResult=true,transport=null;
  const opts={root,app:{options:{projectId:'pal-safety-hub-staging'}},auth,
    onAuthStateChanged:(_a,fn)=>{callbacks.add(fn);if(deferredAuth)authQueue.push(()=>fn(auth.currentUser));else fn(auth.currentUser);return ()=>{callbacks.delete(fn);return true;};},getFunctions:()=>({}),
    httpsCallable:(_f,name)=>async data=>{calls.push({name,data});if(transport)return transport(name,data);
      return {data:await f.routes[name]({auth:f.f.auth(auth.currentUser.uid),data})};},
    readActivationMode:()=>mode,readContext:()=>({actorUid:auth.currentUser.uid,projectId:f.f.project,authGeneration:generation,projectGeneration:0}),
    readOriginals:()=>[{id:f.f.request.parentId,label:'Original synthetic sheet'}],subscribeContext:fn=>{contextChange=fn;return ()=>stopResult;},
    readOperationIds:kind=>{ids++;return {correlationId:kind+'-correlation-001',idempotencyKey:kind+'-operation-001'};}};
  return {f,root,opts,calls,ids:()=>ids,select:()=>root.children[2],buttons:()=>root.children[3].children,editor:()=>root.children[4],signature:()=>root.children[5].children[0],signoff:()=>root.children[6],
    deliverAuth:()=>authQueue.shift()?.(),changed:()=>{generation++;contextChange();},silentChange:()=>generation++,authChanged:()=>{generation++;for(const fn of [...callbacks])fn(auth.currentUser);},mode:v=>mode=v,stop:v=>stopResult=v,transport:v=>transport=v};}
async function loaded(h){h.select().value=h.f.f.request.parentId;h.select().change();h.buttons()[1].click();await settle();assert.equal(h.editor().children.length,20);}
function notes(h,value){h.editor().children.find(label=>label.children[0].attrs['aria-label']==='notes').children[0].value=value;}

test('current app panel connects original, immutable revision and fresh supervisor signoff through actual service models',async()=>{
  const h=harness(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath)),p=create(h.opts);assert.equal(h.calls.length,0);
  await loaded(h);notes(h,'Revised synthetic sheet');h.signature().value='Must not carry forward';h.buttons()[2].click();await settle();
  assert.deepEqual(h.calls.map(c=>c.name),['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','getMyDailySafetySignoffV1']);
  assert.equal(h.f.writes(),3);assert.equal(h.signature().value,'');assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);
  const signButtons=h.signoff().children[3].children;h.signature().value='Must clear on new authorized view';signButtons[0].click();await settle();assert.equal(h.signature().value,'');
  h.signature().value='Fresh explicit supervisor';h.signoff().children[2].children[0].checked=true;signButtons[1].click();await settle();
  assert.equal(h.calls.at(-1).name,'signDailySafetyRevisionV2');assert.equal(h.calls.at(-1).data.signature,'Fresh explicit supervisor');
  assert.equal(h.signature().value,'');assert.equal(h.f.writes(),6);assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);
  signButtons[2].click();await settle();assert.equal(h.calls.at(-1).name,'finalizeDailySafetyRevisionV1');
  assert.equal(h.f.writes(),6);assert.equal(signButtons[2].disabled,true);
  assert.match(h.signoff().children[0].textContent,/unavailable or held/);
  assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);assert.equal(p.close(),true);
});

test('lost create acknowledgement offers readonly confirmation without generating another operation or revision',async()=>{
  const h=harness(),p=create(h.opts);let lose=true;h.transport(async(name,data)=>{const answer=await h.f.routes[name]({auth:h.f.f.auth(h.f.f.author),data});
    if(name==='createDailySafetyRevisionV1'&&lose){lose=false;throw Error('lost');}return {data:answer};});
  await loaded(h);notes(h,'Revised synthetic sheet');h.buttons()[2].click();await settle();assert.equal(h.f.writes(),3);assert.equal(h.buttons()[2].disabled,true);assert.equal(h.buttons()[3].disabled,false);
  h.buttons()[2].click();await settle();assert.equal(h.ids(),1);h.buttons()[3].click();await settle();
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);assert.equal(h.calls.filter(c=>c.name==='reconcileDailySafetyRevisionV1').length,1);
  assert.equal(h.f.writes(),3);assert.equal(h.ids(),1);assert.equal(p.close(),true);
});

test('closing and reopening the same app session preserves uncertain create as confirmation-only',async()=>{
  const h=harness();let p=create(h.opts),lose=true;h.transport(async(name,data)=>{const answer=await h.f.routes[name]({auth:h.f.f.auth(h.f.f.author),data});
    if(name==='createDailySafetyRevisionV1'&&lose){lose=false;throw Error('lost');}return {data:answer};});
  await loaded(h);notes(h,'Revised synthetic sheet');h.buttons()[2].click();await settle();const oldButton=h.buttons()[2];assert.equal(p.close(),true);
  p=create(h.opts);h.select().value=h.f.f.request.parentId;h.select().change();assert.equal(h.buttons()[2].disabled,true);assert.equal(h.buttons()[3].disabled,false);
  oldButton.click();h.buttons()[3].click();await settle();assert.equal(h.f.writes(),3);assert.equal(h.ids(),1);
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);assert.equal(p.close(),true);
});

test('context change closes editor and suppresses a late original response; failed unsubscribe retains root ownership',async()=>{
  const h=harness(),p=create(h.opts);let release;h.transport(()=>new Promise(r=>release=r));h.select().value=h.f.f.request.parentId;h.select().change();h.buttons()[1].click();await settle();
  h.changed();assert.equal(h.root.children.length,0);release({data:{}});await settle();assert.equal(h.root.children.length,0);assert.equal(h.f.writes(),0);assert.equal(p.close(),true);
  const bad=harness(),q=create(bad.opts);bad.stop(false);assert.equal(q.close(),false);assert.throws(()=>create(bad.opts),/UNAVAILABLE/);
});

test('disabled panel performs no binding, original reads or requests; same-UID Auth event clears displayed data',async()=>{
  const off=harness();off.mode('disabled');off.opts.readOriginals=()=>{throw Error('must not read');};off.opts.getFunctions=()=>{throw Error('must not bind');};
  const p=create(off.opts);assert.equal(off.root.children.length,0);assert.equal(off.calls.length,0);assert.equal(p.close(),true);
  const h=harness(),q=create(h.opts);await loaded(h);const input=h.signature();input.value='discard';h.authChanged();assert.equal(h.root.children.length,0);assert.equal(input.value,'');assert.equal(h.f.writes(),0);assert.equal(q.close(),true);
});

test('generation change before host notification denies child signature and suppresses late child view',async()=>{
  for(const stage of ['sign','late-view']){
    const h=harness(),p=create(h.opts);await loaded(h);notes(h,'Revised synthetic sheet');h.buttons()[2].click();await settle();
    const buttons=h.signoff().children[3].children;let release;
    if(stage==='late-view')h.transport((name,data)=>new Promise(r=>release=async()=>r({data:await h.f.routes[name]({auth:h.f.f.auth(h.f.f.author),data})})));
    buttons[0].click();await settle();
    if(stage==='sign'){h.signature().value='Never submit';h.signoff().children[2].children[0].checked=true;}
    h.silentChange();if(stage==='late-view'){await release();await settle();}else{buttons[1].click();await settle();}
    assert.equal(h.f.writes(),3);assert.equal(h.calls.some(c=>c.name==='signDailySafetyRevisionV2'),false);
    assert.equal(h.signature().value,'');assert.equal(h.signoff().children[1].textContent,'');p.close();
  }
});

test('real asynchronous initial Auth ordering enables child selection only after observation and ignores callbacks after close',async()=>{
  for(const closeEarly of [false,true]){
    const h=harness({deferredAuth:true}),p=create(h.opts);assert.equal(h.select().disabled,true);assert.equal(h.buttons()[1].disabled,true);assert.equal(h.calls.length,0);
    h.deliverAuth();await loaded(h);notes(h,'Revised synthetic sheet');h.buttons()[2].click();await settle();
    const buttons=h.signoff().children[3].children;assert.equal(buttons[0].disabled,true);assert.equal(h.f.writes(),3);
    if(closeEarly){assert.equal(p.close(),true);h.deliverAuth();await settle();assert.equal(h.root.children.length,0);assert.equal(h.f.writes(),3);continue;}
    h.deliverAuth();assert.equal(buttons[0].disabled,false);buttons[0].click();await settle();
    h.signature().value='Fresh async signature';h.signoff().children[2].children[0].checked=true;buttons[1].click();await settle();
    assert.equal(h.calls.at(-1).name,'signDailySafetyRevisionV2');assert.equal(h.f.writes(),6);assert.equal(p.close(),true);
  }
});

test('freshly loaded panel recovers committed authoring outcome using only durable identifiers and no resend',async()=>{
  const {createDailySafetyRevisionRecoveryCallableCandidate}=createRequire(import.meta.url)('../functions/daily-safety-revision-recovery-callable-candidate.js');
  const h=harness(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath)),saved=new Map();
  const store=()=>load('daily-safety-revision-recovery-store.js').createDailySafetyRevisionRecoveryStore({storage:{getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)}});
  h.opts.authoringRecoveryStore=store();const routes={...h.f.routes,...createDailySafetyRevisionRecoveryCallableCandidate(h.f.options)};let lose=true;
  h.transport(async(name,data)=>{const answer=await routes[name]({auth:h.f.f.auth(h.f.f.author),data});
    if(name==='createDailySafetyRevisionV1'&&lose){lose=false;throw Error('lost ack');}return {data:answer};});
  let p=create(h.opts);await loaded(h);notes(h,'Private changed content never stored in browser');h.buttons()[2].click();await settle();
  assert.equal(h.f.writes(),3);assert.equal(saved.size,1);const raw=[...saved.values()][0];
  assert.ok(!raw.includes('Private changed content'));assert.ok(!raw.includes('signature'));assert.ok(!raw.includes('changes'));
  assert.equal(p.close(),true);
  h.opts.authoringRecoveryStore=store();p=load('daily-safety-project-panel.js').createDailySafetyProjectPanel(h.opts);
  h.select().value=h.f.f.request.parentId;h.select().change();assert.equal(h.buttons()[3].disabled,false);assert.equal(h.buttons()[2].disabled,true);
  const before=h.calls.length;h.buttons()[3].click();await settle();
  assert.deepEqual(h.calls.slice(before).map(c=>c.name),['recoverMyDailySafetyRevisionV1','getMyDailySafetySignoffV1']);
  assert.deepEqual(Object.keys(h.calls[before].data).sort(),['correlationId','expectedParentFingerprint','idempotencyKey','parentId','projectId']);
  assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,1);assert.equal(h.ids(),1);assert.equal(h.f.writes(),3);
  assert.equal(h.signoff().children[3].children[0].disabled,false);assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);
  assert.equal(p.close(),true);
});

test('authoring descriptor storage failure prevents the first write and never falls back to legacy save',async()=>{
  const h=harness();let broken=false;
  h.opts.authoringRecoveryStore=load('daily-safety-revision-recovery-store.js').createDailySafetyRevisionRecoveryStore({storage:{getItem:()=>null,setItem:()=>{broken=true;throw Error('storage full');}}});
  const p=create(h.opts);await loaded(h);notes(h,'Changed');h.buttons()[2].click();await settle();
  assert.equal(broken,true);assert.equal(h.calls.filter(c=>c.name==='createDailySafetyRevisionV1').length,0);assert.equal(h.f.writes(),0);
  assert.equal(p.close(),true);
});
