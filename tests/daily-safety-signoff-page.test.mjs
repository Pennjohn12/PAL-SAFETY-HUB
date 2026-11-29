// Injected DOM and transport; actual workspace and current callable services.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {completionCurrentFixture} from './helpers/daily-safety-completion-current-fixture.mjs';
function load(name){let source=fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\r?\n/gm,(_l,n,file)=>{const dep=load(file);for(const k of n.split(',').map(k=>k.trim())){keys.push(k);values.push(dep[k]);}return '';});
  const names=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  return new Function(...keys,source.replace(/export (function|const) /g,'$1 ')+';return {'+names.join(',')+'};')(...values);}
const {createDailySafetySignoffPage:create,PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE}=load('daily-safety-signoff-page.js');
const {createDailySafetySignoffRecoveryStore:createStore}=load('daily-safety-signoff-recovery-store.js');
const {createDailySafetySignoffRecoveryCallableCandidate:createRecoveryRoutes}=createRequire(import.meta.url)('../functions/daily-safety-signoff-recovery-callable-candidate');
class Element{constructor(tag,doc){this.tag=tag;this.ownerDocument=doc;this.nodeType=1;this.children=[];this.textContent='';this.events={};this.disabled=false;}
  setAttribute(){}append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=nodes;}
  addEventListener(name,fn){this.events[name]=fn;}click(){this.events.click?.();}}
async function settle(){for(let i=0;i<12;i++)await new Promise(r=>setImmediate(r));}
async function harness(prepare=true){const f=completionCurrentFixture();if(prepare)await f.prepare();else await f.service.createRevision({auth:f.f.auth(f.f.author),data:structuredClone(f.f.request)});const doc={createElement:tag=>new Element(tag,doc)},root=new Element('root',doc);
  const auth={currentUser:{uid:f.f.author}},calls=[];let authFn,selectionFn,activationFn,mode='enabled',capture=()=>f.f.supervisor.signature,ids=0,stops=0;
  const options={root,app:{options:{projectId:'pal-safety-hub-staging'}},auth,
    onAuthStateChanged:(_auth,fn)=>{authFn=fn;fn(auth.currentUser);return ()=>stops++;},getFunctions:()=>({}),
    httpsCallable:(_f,name)=>async data=>{calls.push(name);return {data:await f.routes[name]({auth:f.f.auth(auth.currentUser.uid),data})};},
    readActivationMode:()=>mode,subscribeSelection:fn=>{selectionFn=fn;return ()=>stops++;},subscribeActivation:fn=>{activationFn=fn;return ()=>stops++;},
    readSignature:()=>capture(),readOperationIds:kind=>{ids++;const src=kind==='sign'?f.f.supervisor:f.request().data;return {correlationId:src.correlationId,idempotencyKey:src.idempotencyKey};}};
  const {projectId,revisionId,expectedRevisionFingerprint}=f.request().data;
  return {f,root,options,calls,selection:{projectId,revisionId,expectedRevisionFingerprint,slotId:'supervisor'},ids:()=>ids,
    buttons:()=>root.children[3].children,content:()=>root.children[1],consent:()=>root.children[2].children[0],
    select:s=>selectionFn(s),changed:user=>{auth.currentUser=user;authFn(user);},activate:()=>{mode='disabled';activationFn();},
    mode:m=>mode=m,capture:fn=>capture=fn,stops:()=>stops};}
test('inactive DOM makes no request; explicit authorized view and signature compose through actual workspace and service',async()=>{
  const h=await harness(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath));assert.equal(PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE,'disabled');
  const p=create(h.options);h.select(h.selection);assert.deepEqual(h.calls,[]);
  const [open,sign,finalize]=h.buttons();assert.equal(sign.disabled,true);open.click();await settle();
  assert.ok(h.content().textContent.includes('"supervisor_signature": ""'));assert.equal(sign.disabled,false);
  sign.click();await settle();assert.equal(h.ids(),0);h.consent().checked=true;sign.click();await settle();
  assert.deepEqual(h.calls,['getMyDailySafetySignoffV1','signDailySafetyRevisionV2']);assert.equal(h.ids(),1);
  assert.equal(sign.disabled,true);assert.equal(h.content().textContent,'');assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);
  finalize.click();await settle();assert.equal(h.calls.at(-1),'finalizeDailySafetyRevisionV1');p.close();assert.equal(h.stops(),3);
  const off=await harness();off.mode('disabled');create(off.options);assert.deepEqual(off.calls,[]);assert.ok(off.buttons().every(b=>b.disabled));
});
test('lost completion acknowledgement exposes only explicit read-only confirmation and never obtains new keys',async()=>{
  const h=await harness(),p=create(h.options);h.select(h.selection);let lost=false;
  h.f.onSettled(n=>{if(n===3&&!lost){lost=true;throw Error('lost ack');}});
  h.buttons()[2].click();await settle();assert.equal(h.f.writes(),17);assert.equal(h.ids(),1);assert.equal(h.buttons()[2].disabled,true);
  h.buttons()[2].click();await settle();assert.equal(h.calls.length,1);h.f.onSettled(null);h.buttons()[4].click();await settle();
  assert.deepEqual(h.calls,['finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1']);assert.equal(h.ids(),1);assert.equal(h.f.writes(),17);p.close();
});
test('Auth/project/revision/activation transitions clear the document and suppress late signature capture',async()=>{
  for(const change of ['auth','project','revision','activation']){const h=await harness(),p=create(h.options);h.select(h.selection);h.buttons()[0].click();await settle();
    let release;h.capture(()=>new Promise(r=>release=r));h.consent().checked=true;h.buttons()[1].click();await settle();
    if(change==='auth')h.changed({uid:h.f.f.attendee});else if(change==='activation')h.activate();
    else h.select({...h.selection,...(change==='project'?{projectId:'other-project'}:{revisionId:'r_'+'9'.repeat(64)})});
    assert.equal(h.content().textContent,'');release('late signature');await settle();assert.equal(h.ids(),0);assert.deepEqual(h.calls,['getMyDailySafetySignoffV1']);p.close();}
});
test('authorized display uses literal text only and retired page events cannot erase a successor',async()=>{
  const h=await harness();h.options.httpsCallable=(_f,name)=>async data=>({data:{status:'ready-for-signoff',...data,
    revisionFingerprint:h.selection.expectedRevisionFingerprint,formKey:'daily-safety-meeting',documentData:{text:'<img src=x onerror=alert(1)>'}}});
  const p=create(h.options);h.select(h.selection);h.buttons()[0].click();await settle();assert.match(h.content().textContent,/<img src=x/);assert.equal(h.content().children.length,0);
  const old=h.buttons()[0];p.close();const next=create(h.options);h.select(h.selection);old.click();await settle();assert.equal(h.content().textContent,'');next.close();
});
test('throwing activation and failed clear invalidate prior selection and retain failed-close ownership',async()=>{
  for(const fault of ['mode','clear']){
    const h=await harness();let failMode=false;h.options.readActivationMode=()=>{if(failMode)throw Error('mode unavailable');return 'enabled';};
    const p=create(h.options);h.select(h.selection);h.buttons()[0].click();await settle();
    const prior=h.buttons(),content=h.content();
    if(fault==='mode')failMode=true;
    else Object.defineProperty(content,'textContent',{get:()=> 'unclearable',set:()=>{throw Error('clear failed');}});
    assert.equal(p.selectRevision(h.selection),false);prior[2].click();await settle();assert.equal(h.calls.length,1);
    if(fault==='clear'){assert.equal(p.close(),false);assert.equal(h.root.children.length,0);assert.throws(()=>create(h.options),/UNAVAILABLE/);}
    else {assert.equal(content.textContent,'');assert.equal(p.close(),true);}
  }
});
test('failed host or Auth unsubscription stays failed and retired Auth callbacks cannot mutate successor',async()=>{
  for(const which of ['selection','auth']){
    const h=await harness();let callback;
    if(which==='selection')h.options.subscribeSelection=()=>()=>{throw Error('unsubscribe failed');};
    else h.options.onAuthStateChanged=(_a,fn)=>{callback=fn;fn(h.options.auth.currentUser);return ()=>false;};
    const p=create(h.options);assert.equal(p.close(),false);assert.equal(p.close(),false);assert.throws(()=>create(h.options),/UNAVAILABLE/);
    callback?.({uid:h.f.f.attendee});assert.equal(h.root.children[1].textContent,'');
  }
  const h=await harness();let old;h.options.onAuthStateChanged=(_a,fn)=>{old=fn;fn(h.options.auth.currentUser);return ()=>{};};
  const p=create(h.options),retired=old;assert.equal(p.close(),true);const next=create(h.options);h.select(h.selection);h.buttons()[0].click();await settle();
  const before=h.content().textContent;retired(null);assert.equal(h.content().textContent,before);next.close();
});
test('synchronous initialization closure holds root until returned cleanup settles and preserves failures',async()=>{
  for(const source of ['selection','activation','auth'])for(const outcome of ['false','throw','success']){
    const h=await harness();let stopped=0,activationRegistrations=0;
    const cleanup=()=>{stopped++;if(outcome==='throw')throw Error('late cleanup failed');return outcome==='success';};
    const attemptSuccessor=()=>assert.throws(()=>create(h.options),/UNAVAILABLE/);
    if(source==='selection'){
      h.options.subscribeSelection=fn=>{h.mode('disabled');fn(h.selection);attemptSuccessor();return cleanup;};
      h.options.subscribeActivation=()=>{activationRegistrations++;return ()=>{};};
    }else if(source==='activation')h.options.subscribeActivation=fn=>{assert.equal(fn(),false);attemptSuccessor();return cleanup;};
    else h.options.onAuthStateChanged=(_a,fn,error)=>{fn(h.options.auth.currentUser);error();attemptSuccessor();return cleanup;};
    const page=create(h.options);assert.equal(stopped,1);assert.equal(page.close(),outcome==='success');assert.equal(page.close(),outcome==='success');
    if(source==='selection')assert.equal(activationRegistrations,0);
    if(outcome!=='success')assert.throws(()=>create(h.options),/UNAVAILABLE/);
    else {h.mode('disabled');const successor=create(h.options);assert.equal(successor.close(),true);}
    assert.deepEqual(h.calls,[]);
  }
});

test('recreated page exposes saved uncertain completion only as explicit read-only confirmation',async()=>{
  const h=await harness(),saved=new Map();h.options.recoveryStore=createStore({storage:{getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)}});
  const routes={...h.f.routes,...createRecoveryRoutes(h.f.options)};let lose=true;
  h.options.httpsCallable=(_f,name)=>async data=>{h.calls.push(name);const result=await routes[name]({auth:h.f.f.auth(h.options.auth.currentUser.uid),data});
    if(lose&&name==='finalizeDailySafetyRevisionV1'){lose=false;throw Error('lost ack');}return {data:result};};
  let p=create(h.options);h.select(h.selection);h.buttons()[2].click();await settle();
  assert.equal(h.f.writes(),17);assert.equal(saved.size,1);assert.equal(h.ids(),1);p.close();
  p=create(h.options);h.select(h.selection);assert.equal(h.buttons()[2].disabled,true);assert.equal(h.buttons()[4].disabled,false);
  h.buttons()[2].click();h.buttons()[4].click();await settle();
  assert.deepEqual(h.calls,['finalizeDailySafetyRevisionV1','recoverMyDailySafetyCompletionV1']);assert.equal(h.ids(),1);assert.equal(h.f.writes(),17);
  assert.equal(h.root.children[0].textContent,'Revision completion confirmed.');p.close();assert.equal(saved.size,1);
});

test('attendee page holds unresolved identity, then signs only the audited own slot and recovers a lost acknowledgement without resend',async()=>{
  const h=await harness(false),saved=new Map(),original=structuredClone(h.f.model.docs.get(h.f.f.parentPath));
  h.options.auth.currentUser={uid:h.f.f.attendee};h.capture(()=>h.f.f.own.signature);
  let ids=0;h.options.readOperationIds=()=>{ids++;return {correlationId:h.f.f.own.correlationId,idempotencyKey:h.f.f.own.idempotencyKey};};
  h.options.recoveryStore=createStore({storage:{getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)}});
  const routes={...h.f.routes,...createRecoveryRoutes(h.f.options)};let lose=false;
  h.options.httpsCallable=(_f,name)=>async data=>{h.calls.push(name);const result=await routes[name]({auth:h.f.f.auth(h.options.auth.currentUser.uid),data});
    if(lose&&name==='signDailySafetyRevisionV2'){lose=false;throw Error('lost acknowledgement');}return {data:result};};
  const selection={...h.selection,slotId:'attendee:0'};let p=create(h.options);h.select(selection);
  h.buttons()[0].click();await settle();assert.equal(h.buttons()[1].disabled,true);assert.equal(h.content().textContent,'');assert.equal(h.f.writes(),3);
  await h.f.service.assignRevisionAttendee({auth:h.f.f.auth(h.f.f.admin),data:{...h.f.f.assignment,expectedRevisionFingerprint:selection.expectedRevisionFingerprint}});
  assert.equal(h.f.writes(),8);h.buttons()[0].click();await settle();assert.equal(h.buttons()[1].disabled,false);
  assert.match(h.content().textContent,/"slot": "attendee:0"/);assert.equal(h.buttons()[5].disabled,true);
  lose=true;h.consent().checked=true;h.buttons()[1].click();await settle();assert.equal(h.f.writes(),11);assert.equal(ids,1);assert.equal(h.buttons()[1].disabled,true);
  assert.equal(saved.size,1);assert.equal([...saved.values()][0].includes(h.f.f.own.signature),false);p.close();
  p=create(h.options);h.select(selection);assert.equal(h.buttons()[3].disabled,false);assert.equal(h.buttons()[5].disabled,true);
  h.buttons()[1].click();h.buttons()[3].click();await settle();assert.equal(h.calls.at(-1),'recoverMyDailySafetySignatureV1');
  assert.equal(h.root.children[0].textContent,'Signature recorded. Completion is a separate explicit action.');assert.equal(h.buttons()[0].disabled,false);
  assert.equal(h.calls.filter(n=>n==='signDailySafetyRevisionV2').length,1);assert.equal(h.f.writes(),11);assert.equal(ids,1);
  assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);assert.equal(h.f.model.docs.get(h.f.f.groups[0][0]).state,'awaiting-fresh-signoff');p.close();
});

test('attendee page cannot read a supervisor or another attendee slot, nor recover a different account pending signature',async()=>{
  for(const slotId of ['supervisor','attendee:1']){
    const h=await harness();h.options.auth.currentUser={uid:h.f.f.attendee};const before=h.f.writes(),p=create(h.options);
    h.select({...h.selection,slotId});h.buttons()[0].click();await settle();assert.equal(h.content().textContent,'');
    assert.equal(h.buttons()[1].disabled,true);assert.equal(h.f.writes(),before);p.close();
  }
  const h=await harness(),saved=new Map();h.options.recoveryStore=createStore({storage:{getItem:k=>saved.get(k)??null,setItem:(k,v)=>saved.set(k,v)}});
  const {projectId,revisionId,expectedRevisionFingerprint}=h.selection;
  h.options.recoveryStore.reserve({actorUid:h.f.f.author,projectId,revisionId,expectedRevisionFingerprint},'signature',
    {projectId,revisionId,expectedRevisionFingerprint,slotId:'supervisor',signature:h.f.f.supervisor.signature,confirmed:true,correlationId:h.f.f.supervisor.correlationId,idempotencyKey:h.f.f.supervisor.idempotencyKey});
  h.options.auth.currentUser={uid:h.f.f.attendee};const p=create(h.options);h.select({...h.selection,slotId:'attendee:0'});
  assert.equal(h.buttons()[3].disabled,true);h.buttons()[3].click();await settle();assert.deepEqual(h.calls,[]);p.close();
});

test('attendee selection cannot initiate supervisor finalization or capture completion operation IDs',async()=>{
  const h=await harness();h.options.auth.currentUser={uid:h.f.f.attendee};
  const p=create(h.options);h.select({...h.selection,slotId:'attendee:0'});
  assert.equal(h.buttons()[2].disabled,true);
  h.buttons()[2].click();await settle();
  h.buttons()[2].disabled=false;h.buttons()[2].click();await settle();
  assert.equal(h.ids(),0);assert.deepEqual(h.calls,[]);p.close();
});

test('without storage, reselection keeps uncertain signoff buttons held and confirms through actual read-only recovery routes',async()=>{
  for(const kind of ['signature','completion']){
    const h=await harness(),routes={...h.f.routes,...createRecoveryRoutes(h.f.options)},original=structuredClone(h.f.model.docs.get(h.f.f.parentPath));
    const write=kind==='signature'?'signDailySafetyRevisionV2':'finalizeDailySafetyRevisionV1';
    h.options.httpsCallable=(_f,name)=>async data=>{h.calls.push(name);const value=await routes[name]({auth:h.f.f.auth(h.options.auth.currentUser.uid),data});
      if(name===write)throw Error('lost acknowledgement');return {data:value};};
    const p=create(h.options);h.select(h.selection);
    if(kind==='signature'){h.buttons()[0].click();await settle();h.consent().checked=true;}
    h.buttons()[kind==='signature'?1:2].click();await settle();const writes=h.f.writes();assert.equal(h.ids(),1);
    h.changed({uid:h.f.f.author});h.select(h.selection);
    assert.equal(h.buttons()[kind==='signature'?1:2].disabled,true);assert.equal(h.buttons()[kind==='signature'?3:4].disabled,false);
    h.buttons()[kind==='signature'?1:2].click();h.buttons()[kind==='signature'?3:4].click();await settle();
    assert.equal(h.calls.at(-1),kind==='signature'?'recoverMyDailySafetySignatureV1':'recoverMyDailySafetyCompletionV1');
    assert.equal(h.calls.filter(n=>n===write).length,1);assert.equal(h.ids(),1);assert.equal(h.f.writes(),writes);
    assert.equal(h.root.children[0].textContent,kind==='signature'?'Signature recorded. Completion is a separate explicit action.':'Revision completion confirmed.');
    assert.deepEqual(h.f.model.docs.get(h.f.f.parentPath),original);p.close();
  }
});
