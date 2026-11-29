// Applies the candidate patch ONLY in memory. No browser, SDK, network or files
// are mutated. Current panel/workspace and new callable use injected DOM/Auth/DB.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyCompletedOwnViewCallableCandidate}=require('../functions/daily-safety-completed-own-view-callable-candidate');
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8').replace(/\r\n/g,'\n');
const patch=fs.readFileSync(new URL('../tools/package8-completed-own-view-integration-r01.patch',import.meta.url),'utf8');
const lines=patch.trimEnd().split('\n');
assert.equal(lines[0],'--- a/assets/js/daily-safety-signoff-page.js');
assert.equal(lines[1],'+++ b/assets/js/daily-safety-signoff-page.js');
assert.match(lines[2],/^@@ -1,\d+ \+1,\d+ @@$/);
const removed=lines.slice(3).filter(l=>l.startsWith('-')).map(l=>l.slice(1)).join('\n')+'\n';
const added=lines.slice(3).filter(l=>l.startsWith('+')).map(l=>l.slice(1)).join('\n')+'\n';
const currentPage=read('daily-safety-signoff-page.js');
// The same focused composition remains usable after the integration owner
// applies this exact patch. An unrelated source version still fails closed.
assert.ok(currentPage===removed||currentPage===added,'Signoff page differs from exact patch base/result');
function load(name){let source=name==='daily-safety-signoff-page.js'?added:read(name);const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\n/gm,(_l,n,file)=>{const dep=load(file);for(const k of n.split(',').map(k=>k.trim())){keys.push(k);values.push(dep[k]);}return '';});
  const names=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  return new Function(...keys,source.replace(/export (function|const) /g,'$1 ')+';return {'+names.join(',')+'};')(...values);}
class Element{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';this.value='';this.events={};this.disabled=false;this.attrs={};}
  setAttribute(k,v){this.attrs[k]=v;}append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=nodes;}
  addEventListener(name,fn){this.events[name]=fn;}click(){this.events.click?.();}change(){this.events.change?.();}}
const dom=()=>{const doc={createElement:tag=>new Element(tag,doc)};return new Element('root',doc);};
async function settle(){for(let i=0;i<15;i++)await new Promise(r=>setImmediate(r));}
function store(saved){return load('daily-safety-signoff-recovery-store.js').createDailySafetySignoffRecoveryStore({storage:{getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)}});}
async function pageHarness(){const f=completionCurrentFixture();await f.prepare();const saved=new Map(),root=dom(),auth={currentUser:{uid:f.f.author}};
  const routes={...f.routes,...createDailySafetyCompletedOwnViewCallableCandidate(f.options)},calls=[],listeners=new Set();
  let mode='enabled',selectionFn,activationFn,ids=0,transport=null,bindings=0;
  const options={root,app:{options:{projectId:'pal-safety-hub-staging'}},auth,recoveryStore:store(saved),
    onAuthStateChanged:(_auth,fn)=>{bindings++;listeners.add(fn);fn(auth.currentUser);return ()=>{listeners.delete(fn);return true;};},getFunctions:()=>({}),
    httpsCallable:(_functions,name)=>async data=>{calls.push({name,data});return transport?transport(name,data):{data:await routes[name]({auth:f.f.auth(auth.currentUser.uid),data})};},
    readActivationMode:()=>mode,subscribeSelection:fn=>{selectionFn=fn;return ()=>true;},subscribeActivation:fn=>{activationFn=fn;return ()=>true;},
    readSignature:()=>f.f.supervisor.signature,readOperationIds:()=>{ids++;const {correlationId,idempotencyKey}=f.request().data;return {correlationId,idempotencyKey};}};
  const {projectId,revisionId,expectedRevisionFingerprint}=f.request().data;
  return {f,root,saved,options,routes,calls,selection:{projectId,revisionId,expectedRevisionFingerprint,slotId:'supervisor'},
    select:value=>selectionFn(value),buttons:()=>root.children[3].children,content:()=>root.children[1],ids:()=>ids,bindings:()=>bindings,listeners,
    transport:fn=>transport=fn,changed:()=>{for(const fn of [...listeners])fn(auth.currentUser);},disable:()=>{mode='disabled';activationFn();}};}

test('candidate page connects explicit finalize to authorized completed own view with one Auth observation and unchanged original',async()=>{
  const h=await pageHarness(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath)),p=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(h.options);
  h.select(h.selection);assert.equal(h.bindings(),1);assert.equal(h.buttons()[5].disabled,true);assert.equal(h.calls.length,0);
  h.buttons()[2].click();await settle();assert.equal(h.f.writes(),17);assert.equal(h.ids(),1);assert.equal(h.calls.length,1);assert.equal(h.buttons()[5].disabled,false);
  const before=structuredClone([...h.f.model.docs]);h.buttons()[5].click();await settle();
  assert.deepEqual(h.calls.map(c=>c.name),['finalizeDailySafetyRevisionV1','getMyCompletedDailySafetyRevisionV1']);
  const projection=JSON.parse(h.content().textContent);assert.equal(projection.completion.status,'revision-completed');
  assert.equal(projection.document.supervisor_signature,'');assert.ok(projection.document.signIns.every(row=>row.signature===''));
  assert.match(h.root.children[0].textContent,/not a signed original or a history listing/);assert.equal(h.buttons()[1].disabled,true);
  assert.deepEqual([...h.f.model.docs],before);assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);assert.equal(h.ids(),1);
  assert.equal(p.close(),true);assert.equal(h.listeners.size,0);assert.equal(h.content().textContent,'');
});

test('fresh page after lost completion acknowledgment reads saved exact operation without another finalize or key',async()=>{
  const h=await pageHarness();let lose=true;
  h.transport(async(name,data)=>{const answer=await h.routes[name]({auth:h.f.f.auth(h.f.f.author),data});if(name==='finalizeDailySafetyRevisionV1'&&lose){lose=false;throw Error('lost acknowledgment');}return {data:answer};});
  let p=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(h.options);h.select(h.selection);h.buttons()[2].click();await settle();
  assert.equal(h.f.writes(),17);assert.match(h.root.children[0].textContent,/Outcome uncertain/);assert.equal(p.close(),true);
  h.options.recoveryStore=store(h.saved);p=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(h.options);h.select(h.selection);
  assert.equal(h.buttons()[2].disabled,true);assert.equal(h.buttons()[5].disabled,false);h.buttons()[5].click();await settle();
  assert.equal(JSON.parse(h.content().textContent).completion.status,'revision-completed');assert.equal(h.f.writes(),17);assert.equal(h.ids(),1);
  assert.deepEqual(h.calls.map(c=>c.name),['finalizeDailySafetyRevisionV1','getMyCompletedDailySafetyRevisionV1']);
  assert.deepEqual(Object.keys(h.calls[1].data).sort(),['correlationId','expectedRevisionFingerprint','idempotencyKey','projectId','revisionId','slotId']);
  for(const raw of h.saved.values()){assert.ok(!raw.includes('Fresh synthetic'));assert.ok(!raw.includes('documentData'));}
  assert.equal(p.close(),true);
});

test('current project panel reaches completed own view after separate required crew signoff without changing signed original',async()=>{
  const f=completionCurrentFixture(),root=dom(),saved=new Map(),calls=[],auth={currentUser:{uid:f.f.author}},original=structuredClone(f.model.docs.get(f.f.parentPath));
  const routes={...f.routes,...createDailySafetyCompletedOwnViewCallableCandidate(f.options)};let ids=0,bindings=0;
  const p=load('daily-safety-project-panel.js').createDailySafetyProjectPanel({root,app:{options:{projectId:'pal-safety-hub-staging'}},auth,recoveryStore:store(saved),
    onAuthStateChanged:(_a,fn)=>{bindings++;fn(auth.currentUser);return ()=>true;},getFunctions:()=>({}),httpsCallable:(_f,name)=>async data=>{calls.push(name);return {data:await routes[name]({auth:f.f.auth(auth.currentUser.uid),data})};},
    readActivationMode:()=> 'enabled',readContext:()=>({actorUid:auth.currentUser.uid,projectId:f.f.project,authGeneration:0,projectGeneration:0}),
    readOriginals:()=>[{id:f.f.request.parentId,label:'Original'}],subscribeContext:()=>()=>true,
    readOperationIds:kind=>{ids++;return {correlationId:kind+'-correlation-001',idempotencyKey:kind+'-operation-001'};}});
  root.children[2].value=f.f.request.parentId;root.children[2].change();root.children[3].children[1].click();await settle();
  root.children[4].children.find(row=>row.children[0].attrs['aria-label']==='notes').children[0].value='Revised synthetic sheet';
  root.children[3].children[2].click();await settle();const child=root.children[6],buttons=child.children[3].children;
  buttons[0].click();await settle();root.children[5].children[0].value='Fresh supervisor from current panel';child.children[2].children[0].checked=true;buttons[1].click();await settle();
  const fingerprint=f.request().data.expectedRevisionFingerprint;
  // Other crew's already-required explicit actions use separate synthetic actor
  // ports; the own-completed UI neither performs nor grants these actions.
  await f.service.assignRevisionAttendee({auth:f.f.auth(f.f.admin),data:{...f.f.assignment,expectedRevisionFingerprint:fingerprint}});
  await f.service.signRevision({auth:f.f.auth(f.f.attendee),data:{...f.f.own,expectedRevisionFingerprint:fingerprint}});
  buttons[2].click();await settle();assert.equal(f.writes(),17);assert.equal(bindings,2);const before=structuredClone([...f.model.docs]);
  buttons[5].click();await settle();assert.equal(calls.at(-1),'getMyCompletedDailySafetyRevisionV1');
  assert.equal(JSON.parse(child.children[1].textContent).completion.status,'revision-completed');assert.equal(ids,3);
  assert.deepEqual([...f.model.docs],before);assert.deepEqual(f.model.docs.get(f.f.parentPath),original);assert.equal(p.close(),true);
});

test('completed display clears on same-UID Auth, selection and activation changes and ignores late response',async()=>{
  for(const change of ['auth','selection','activation']){const h=await pageHarness(),p=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(h.options);
    h.select(h.selection);h.buttons()[2].click();await settle();let release;
    h.transport(async(name,data)=>{const answer=await h.routes[name]({auth:h.f.f.auth(h.f.f.author),data});return new Promise(r=>release=()=>r({data:answer}));});
    h.buttons()[5].click();await settle();assert.equal(typeof release,'function');
    if(change==='auth')h.changed();else if(change==='selection')h.select(null);else h.disable();
    assert.equal(h.content().textContent,'');release();await settle();assert.equal(h.content().textContent,'');assert.equal(h.f.writes(),17);p.close();}
});

test('current revocation denies completed display; no-descriptor and attendee paths do not dispatch completed route',async()=>{
  const h=await pageHarness(),p=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(h.options);h.select(h.selection);
  h.buttons()[5].click();await settle();assert.equal(h.calls.length,0);h.buttons()[2].click();await settle();h.f.f.auths.get(h.f.f.author).disabled=true;
  h.buttons()[5].click();await settle();assert.equal(h.content().textContent,'');assert.match(h.root.children[0].textContent,/closed/);assert.equal(h.f.writes(),17);p.close();
  const a=await pageHarness(),q=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(a.options);
  a.select({...a.selection,slotId:'attendee:0'});assert.equal(a.buttons()[5].disabled,true);a.buttons()[5].click();await settle();assert.equal(a.calls.length,0);q.close();
  const n=await pageHarness();delete n.options.recoveryStore;const r=load('daily-safety-signoff-page.js').createDailySafetySignoffPage(n.options);
  n.select(n.selection);n.buttons()[2].click();await settle();assert.equal(n.f.writes(),17);assert.equal(n.buttons()[5].disabled,true);assert.equal(n.bindings(),1);r.close();
});
