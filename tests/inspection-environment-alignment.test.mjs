// Actual checked-in source evaluated with synthetic SDK/DOM ports ONLY.
// No remote imports, Firebase SDK, browser, token, network or real app init.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {createLinkedFieldInspectionSubmissionPage,PAL_LINKED_INSPECTION_SUBMISSION_MODE} from '../assets/js/linked-field-inspection-submission-page.js';
import {PAL_LINKED_FIELD_HISTORY_MODE} from '../assets/js/linked-field-history-page.js';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionCallableCandidate}=require('../functions/linked-field-callable-candidate');
const {createLinkedFieldReconciliationCallableCandidate}=require('../functions/linked-field-reconciliation-callable-candidate');
const read=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8');
const html=read('index.html'),environment=read('assets/js/config/pal-environment.js'),config=read('assets/js/config/pal-firebase.js');
function definition(name){
  const marker=new RegExp('    (?:async )?function '+name+'\\('),match=marker.exec(html);assert.ok(match);
  const start=match.index,tail=html.slice(start+match[0].length),next=/\n    (?:async )?function /.exec(tail);assert.ok(next);
  return html.slice(start,start+match[0].length+next.index);
}
function authProjectFixture(){
  const auth={currentUser:null},requests=[],logs=[],draft={job_name:{value:'Unfinished draft'},job_number:{value:'Draft number'}};
  const nodes=new Map(),back={hidden:true,classList:{add:()=>{back.hidden=true;},remove:()=>{back.hidden=false;}}};
  const select={innerHTML:'',value:'',addEventListener:()=>{}},status={textContent:''},hint={textContent:''};
  nodes.set('daily-report-project-select',select);nodes.set('daily-report-cloud-status',status);nodes.set('daily-report-project-hint',hint);
  nodes.set('daily-report-project-back',back);nodes.set('daily-report',{querySelector:()=>({elements:draft})});
  let profile=async user=>({uid:user.uid,role:'foreman'}),stored={id:'old-project',name:'PRIVATE old stored',jobNumber:'old-number'},writes=0,queryHook=null;
  const ports={auth,document:{getElementById:id=>nodes.get(id)},db:{},URLSearchParams,
    window:{location:{search:''}},console:{error:message=>logs.push(message)},
    query:(...args)=>{queryHook?.();return args;},collection:()=>({}),orderBy:()=>({}),
    getDocs:()=>{const d=Promise.withResolvers();requests.push(d);return d.promise;},loadUserProfile:user=>profile(user),
    getStoredCurrentProject:()=>stored,setStoredCurrentProject:value=>{writes++;stored=value;},bindDailyReportProjectSelection:()=>{},showPage:()=>{},
    escapeHtml:value=>String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')};
  const names=['handlePalFormAuthChange','clearDailyReportProjectChoice','isOfficeRole','refreshDailyReportProjects',
    'applyProjectSelectionFromStorage','syncDailyReportProjectFields'];
  const body='let palProjects=[],palCurrentUser=null,palCurrentUserProfile=null,palFormAuthEpoch=0,palProjectRefreshEpoch=0,palDailyReportInitialized=false;'+
    names.map(definition).join('\n')+';return {changed:handlePalFormAuthChange,refresh:refreshDailyReportProjects,apply:applyProjectSelectionFromStorage,sync:syncDailyReportProjectFields,state:()=>({projects:palProjects,profile:palCurrentUserProfile,user:palCurrentUser})};';
  const api=new Function(...Object.keys(ports),body)(...Object.values(ports));
  const emit=user=>{auth.currentUser=user;return api.changed(user);};
  const snapshot=(uid,id='project-'+uid,extra={})=>({forEach:visit=>visit({id,data:()=>({name:'Project '+uid,createdBy:uid,...extra})})});
  return {auth,api,emit,requests,logs,select,status,hint,back,draft,snapshot,
    profile:fn=>profile=fn,stored:()=>stored,writes:()=>writes,queryHook:fn=>queryHook=fn};
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function modeledEnvironment(hostname,protocol='https:',rpc=async()=>{throw Error('Unexpected modeled RPC');}){
  const effects={initialized:[],auth:[],db:[],storage:[],functions:[],bindings:[],requests:[],domReady:0},memo=new Map();
  const window={location:{hostname,protocol}},document={readyState:'loading',addEventListener:name=>{assert.equal(name,'DOMContentLoaded');effects.domReady++;}};
  const envCode=environment.replace(/export (const|function) /g,'$1 ');
  const loadEnv=()=>new Function('window','document',envCode+';return {PAL_ENVIRONMENT,PAL_IS_STAGING,assertKnownPalEnvironment};')(window,document);
  const sdk={
    initializeApp:settings=>{effects.initialized.push(settings.projectId);return Object.freeze({options:Object.freeze(settings)});},
    getAuth:app=>{effects.auth.push(app);return {app,currentUser:null};},
    getFirestore:app=>{effects.db.push(app);return {app};},
    getStorage:app=>{effects.storage.push(app);return {app};},
    getFunctions:(app,region)=>{effects.functions.push({app,region});return {app,region};},
    httpsCallable:(service,name)=>{effects.bindings.push({service,name});return async data=>{
      effects.requests.push({service,name,data});return {data:await rpc(name,data)};
    };}
  };
  function load(){
    // Resolve environment first as the real shared module does. Unknown hosts
    // must throw before any provider initialization/binding can be reached.
    const env=loadEnv(),ports={...sdk,...env};
    const body=config.replace(/^import .*;\r?\n/gm,'').replace(/^export \{[^}]+\};\r?\n/gm,'').replace(/export const /g,'const ');
    const shared=new Function(...Object.keys(ports),body+';return {app,auth,db,storage,submitEmployeeFieldFormCallable};')(...Object.values(ports));
    return {env,shared};
  }
  return {effects,sdk,load};
}

test('actual environment/config source selects exact Staging or Production for every accepted host using one app identity',()=>{
  const cases=[
    ['pal-safety-hub-staging.web.app','staging'],['pal-safety-hub-staging.firebaseapp.com','staging'],
    ['localhost','staging'],['127.0.0.1','staging'],['','staging'],['PAL-SAFETY-HUB-STAGING.WEB.APP','staging'],
    ['pal.jobsiteresources.com','production'],['pal-safety-hub.web.app','production'],['pal-safety-hub.firebaseapp.com','production']
  ];
  for(const [host,expected] of cases){
    const f=modeledEnvironment(host),{env,shared}=f.load(),project=expected==='staging'?'pal-safety-hub-staging':'pal-safety-hub';
    assert.equal(env.PAL_ENVIRONMENT,expected);assert.deepEqual(f.effects.initialized,[project]);
    assert.equal(shared.app.options.projectId,project);assert.equal(shared.auth.app,shared.app);assert.equal(shared.db.app,shared.app);
    assert.equal(shared.storage.app,shared.app);assert.ok(f.effects.functions.every(p=>p.app===shared.app));
    assert.deepEqual(f.effects.functions.map(p=>p.region),['us-central1','us-east1']);assert.equal(f.effects.requests.length,0);
    assert.equal(f.effects.domReady,expected==='staging'?1:0);
  }
  const file=modeledEnvironment('local-file-host','file:').load();assert.equal(file.env.PAL_ENVIRONMENT,'staging');
});

test('unknown and deceptive hosts fail before any modeled SDK initialization, binding or request; index has no hard-coded fallback',()=>{
  for(const host of ['example.invalid','pal-safety-hub-staging.web.app.example.invalid','evil-pal.jobsiteresources.com','::1']){
    const f=modeledEnvironment(host);assert.throws(f.load,/blocked an unrecognized host/);
    for(const key of ['initialized','auth','db','storage','functions','bindings','requests'])assert.equal(f.effects[key].length,0);
  }
  assert.doesNotMatch(html,/initializeApp\(|getAuth\(|getFirestore\(|const firebaseConfig\s*=|AIzaSy/);
  assert.equal([...html.matchAll(/import \{ app, auth, db, submitEmployeeFieldFormCallable \} from "\.\/assets\/js\/config\/pal-firebase\.js"/g)].length,1);
});

test('actual form prelude reuses imported app/Auth/db/callable by reference without initializing another provider',()=>{
  const f=modeledEnvironment('pal-safety-hub-staging.web.app'),{shared}=f.load();
  const start=html.indexOf('    import { app, auth, db, submitEmployeeFieldFormCallable }'),end=html.indexOf('    let palProjects = [];',start);
  assert.ok(start>=0&&end>start);
  const prelude=html.slice(start,end).replace(/^\s*import .*;\r?\n/gm,'');
  const before=f.effects.bindings.length;
  const actual=new Function(...Object.keys(shared),prelude+';return {app,auth,db,submitEmployeeFieldFormCallable};')(...Object.values(shared));
  for(const name of ['app','auth','db','submitEmployeeFieldFormCallable'])assert.equal(actual[name],shared[name]);
  assert.deepEqual(f.effects.initialized,['pal-safety-hub-staging']);assert.equal(f.effects.bindings.length,before);assert.equal(f.effects.requests.length,0);
});

test('legacy ordinary employee callable retains exact east-region route on selected environment without changing Production target',async()=>{
  for(const host of ['pal-safety-hub-staging.web.app','pal.jobsiteresources.com']){
    const f=modeledEnvironment(host,'https:',async(name,data)=>{assert.equal(name,'submitEmployeeFieldForm');return data;}),{shared}=f.load();
    const body={ordinary:'synthetic'};assert.deepEqual(await shared.submitEmployeeFieldFormCallable(body),{data:body});
    assert.equal(f.effects.requests.length,1);const call=f.effects.requests[0];
    assert.equal(call.name,'submitEmployeeFieldForm');assert.equal(call.service.region,'us-east1');assert.equal(call.service.app,shared.app);
    assert.equal(call.service.app.options.projectId,host.includes('staging')?'pal-safety-hub-staging':'pal-safety-hub');
  }
});

test('shared Production app remains rejected by secure adapter even with synthetic enabled mode; source gates remain disabled',()=>{
  assert.equal(PAL_LINKED_INSPECTION_SUBMISSION_MODE,'disabled');assert.equal(PAL_LINKED_FIELD_HISTORY_MODE,'disabled');
  const f=modeledEnvironment('pal.jobsiteresources.com'),{shared}=f.load(),bindings=f.effects.bindings.length;
  let observed=0;
  assert.throws(()=>createLinkedFieldInspectionSubmissionPage({app:shared.app,auth:shared.auth,
    onAuthStateChanged:()=>{observed++;},getFunctions:f.sdk.getFunctions,httpsCallable:f.sdk.httpsCallable,
    readActivationMode:()=> 'enabled',readSelection:()=>{throw Error('Must not read selection');},newId:()=>{throw Error('Must not generate');}}),
  /^Error: FIELD_INSPECTION_SUBMISSION_UNAVAILABLE$/);
  assert.equal(observed,0);assert.equal(f.effects.bindings.length,bindings);assert.equal(f.effects.requests.length,0);
});

test('actual shared Staging source composes one server-protected submission and fresh read-only lost-ack recovery using same Auth/app',async()=>{
  const h=pendingFixture(),raw={...h.routes,...createLinkedFieldSubmissionCallableCandidate(h.options),...createLinkedFieldReconciliationCallableCandidate(h.options)};
  const f=modeledEnvironment('pal-safety-hub-staging.web.app','https:',async(name,data)=>{
    assert.ok(raw[name]);const result=await raw[name]({auth:h.auth('auth-1'),data});
    if(name==='submitLinkedEmployeeFieldFormV2')throw Error('PRIVATE lost acknowledgement');return result;
  }),{shared}=f.load();shared.auth.currentUser={uid:'auth-1'};
  const observers=new Set(),form={nodeType:1},body=h.body();let serial=0;
  const page=createLinkedFieldInspectionSubmissionPage({app:shared.app,auth:shared.auth,
    onAuthStateChanged:(auth,next)=>{assert.equal(auth,shared.auth);observers.add(next);next(auth.currentUser);return()=>observers.delete(next);},
    getFunctions:f.sdk.getFunctions,httpsCallable:f.sdk.httpsCallable,readActivationMode:()=> 'enabled',
    readSelection:()=>({form,formType:body.formType,projectId:body.projectId}),newId:()=> 'environment-operation-'+(++serial)});
  assert.equal(f.effects.requests.length,0);
  assert.equal((await page.submit({form,formType:body.formType,boundedFormPayload:body.boundedFormPayload})).status,'needs-verification');
  assert.equal(f.effects.requests.filter(c=>c.name==='submitLinkedEmployeeFieldFormV2').length,1);
  assert.ok(f.effects.requests.every(c=>c.service.app===shared.app&&c.service.region==='us-central1'));
  page.close();assert.equal(observers.size,0);
  const rows=structuredClone([...h.f.docs]),fresh=serverRecoveryClient(h);fresh.select(body.formType);
  const list=await fresh.api.list(),saved=await fresh.api.open(list.items[0].pendingId);
  assert.equal((await fresh.api.confirm(saved.request)).status,'confirmed');assert.deepEqual([...h.f.docs],rows);
  assert.equal(fresh.calls.includes('submitLinkedEmployeeFieldFormV2'),false);fresh.close();
});

test('actual form Auth callback clears private selector immediately and ignores obsolete profile before project dispatch',async()=>{
  const f=authProjectFixture(),oldProfile=Promise.withResolvers();f.profile(user=>user.uid==='A'?oldProfile.promise:Promise.resolve({uid:'B',role:'foreman'}));
  const a=f.emit({uid:'A'});assert.equal(f.requests.length,0);const b=f.emit({uid:'B'});await tick();
  assert.equal(f.requests.length,1);f.requests[0].resolve(f.snapshot('B'));await b;
  const shown=f.select.innerHTML;oldProfile.resolve({uid:'A',role:'admin'});await a;
  assert.equal(f.api.state().profile.uid,'B');assert.equal(f.select.innerHTML,shown);assert.equal(f.requests.length,1);
  assert.doesNotMatch(f.select.innerHTML,/Project A/);
});

test('late old-account project success or failure cannot erase newer selector or restore prior private projects',async()=>{
  for(const fail of [false,true]){
    const f=authProjectFixture(),a=f.emit({uid:'A'});await tick();const b=f.emit({uid:'B'});await tick();
    assert.equal(f.requests.length,2);f.requests[1].resolve(f.snapshot('B'));await b;
    const shown=f.select.innerHTML,hint=f.hint.textContent;
    if(fail)f.requests[0].reject(Error('PRIVATE old failure'));else f.requests[0].resolve(f.snapshot('A'));
    await a;assert.equal(f.select.innerHTML,shown);assert.equal(f.hint.textContent,hint);assert.equal(f.api.state().projects[0].id,'project-B');
    assert.equal(f.logs.length,0);
  }
});

test('signout and failed next-account refresh leave no prior selector/cache while preserving drafts and stored evidence',async()=>{
  const f=authProjectFixture(),a=f.emit({uid:'A'});await tick();f.requests[0].resolve(f.snapshot('A'));await a;
  const stored=structuredClone(f.stored()),draft=structuredClone(f.draft);await f.emit(null);
  assert.deepEqual(f.api.state().projects,[]);assert.equal(f.api.state().profile,null);assert.doesNotMatch(f.select.innerHTML,/Project A/);
  assert.equal(f.select.value,'');assert.equal(f.back.hidden,true);assert.deepEqual(f.draft,draft);assert.deepEqual(f.stored(),stored);assert.equal(f.writes(),0);
  const b=f.emit({uid:'B'});await tick();f.requests[1].reject(Error('PRIVATE B failure'));await b;
  assert.deepEqual(f.api.state().projects,[]);assert.doesNotMatch(f.select.innerHTML,/Project A/);assert.equal(f.status.textContent,'Cloud unavailable');
  assert.deepEqual(f.logs,['Project list unavailable.']);assert.deepEqual(f.draft,draft);assert.deepEqual(f.stored(),stored);
});

test('overlapping refreshes and Auth reentry during row materialization cannot commit obsolete project data',async()=>{
  const f=authProjectFixture(),first=f.emit({uid:'A'});await tick();const next=f.api.refresh();assert.equal(f.requests.length,2);
  f.requests[1].resolve(f.snapshot('A','newest'));await next;f.requests[0].resolve(f.snapshot('A','obsolete'));await first;
  assert.deepEqual(f.api.state().projects.map(p=>p.id),['newest']);
  const pending=f.api.refresh();f.requests[2].resolve({forEach:visit=>visit({id:'old',data:()=>{void f.emit(null);return{name:'PRIVATE stale',createdBy:'A'};}})});
  await pending;assert.deepEqual(f.api.state().projects,[]);assert.doesNotMatch(f.select.innerHTML,/PRIVATE|newest|obsolete/);
});

test('stored or URL project hints do not refill another account form unless current list contains the exact ID',async()=>{
  const f=authProjectFixture(),a=f.emit({uid:'A'});await tick();f.requests[0].resolve(f.snapshot('A','assigned-project'));await a;
  assert.equal(f.select.value,'');assert.equal(f.draft.job_name.value,'Unfinished draft');assert.equal(f.writes(),0);
  f.select.value='old-project';f.api.sync();assert.equal(f.draft.job_name.value,'Unfinished draft');assert.equal(f.writes(),0);
  f.select.value='assigned-project';f.api.sync();assert.equal(f.draft.job_name.value,'Project A');assert.equal(f.stored().id,'assigned-project');assert.equal(f.writes(),1);
});

test('query-construction Auth invalidation prevents stale dispatch; option IDs remain authoritative and HTML-escaped',async()=>{
  const f=authProjectFixture();let fired=false;f.queryHook(()=>{if(!fired){fired=true;void f.emit(null);}});
  await f.emit({uid:'A'});assert.equal(f.requests.length,0);assert.deepEqual(f.api.state().projects,[]);
  f.queryHook(null);const pending=f.emit({uid:'B'});await tick();f.requests[0].resolve(f.snapshot('B','id"<safe>',{id:'forged',name:'<synthetic>'}));await pending;
  assert.equal(f.api.state().projects[0].id,'id"<safe>');assert.match(f.select.innerHTML,/value="id&quot;&lt;safe&gt;"/);
  assert.doesNotMatch(f.select.innerHTML,/<synthetic>|forged/);
});
