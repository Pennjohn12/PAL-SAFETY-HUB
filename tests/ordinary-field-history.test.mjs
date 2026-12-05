// Actual reader + actual current-session/project policies, synthetic SDK ports.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import Module,{createRequire} from 'node:module';
import vm from 'node:vm';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
import {createOrdinaryFieldHistory as createBrowserHistory} from '../assets/js/ordinary-field-history.js';
const require=createRequire(import.meta.url),candidate=buildLegacyIncidentCandidates();
// Refuse external package resolution BEFORE importing the local policy closure.
function localOnly(file,seen=new Set()){
  file=path.resolve(file);if(seen.has(file))return;seen.add(file);
  for(const match of fs.readFileSync(file,'utf8').matchAll(/\brequire\(['"]([^'"]+)['"]\)/g)){
    if(match[1]==='node:crypto'||match[1]==='crypto')continue;
    assert.ok(match[1].startsWith('.'),'external SDK import prohibited');
    let next=path.resolve(path.dirname(file),match[1]);if(!path.extname(next))next+='.js';localOnly(next,seen);
  }
}
const session=path.resolve('functions/linked-field-session-service.js'),project=path.resolve('functions/linked-field-project-normalizer.js');
localOnly(session);localOnly(project);
const policy={module:{exports:{}}};vm.runInNewContext(candidate.policy,policy);
const filename=path.resolve('functions/ordinary-field-history.js'),module=new Module(filename);
module.filename=filename;
module.require=name=>{
  if(name==='./legacy-field-form-boundary')return policy.module.exports;
  if(name==='node:crypto')return require(name);
  assert.ok(['./linked-field-session-service','./linked-field-project-normalizer','../functions-employee-link/activation-mode'].includes(name));
  return require(path.resolve(path.dirname(filename),name));
};
module._compile(fs.readFileSync(filename,'utf8'),filename);
const {createOrdinaryFieldHistory}=module.exports;
const transportFilename=path.resolve('functions/ordinary-field-history-callable-candidate.js'),transport=new Module(transportFilename);
transport.filename=transportFilename;transport.require=name=>{
  if(name==='./ordinary-field-history')return module.exports;
  assert.ok(['../functions-employee-link/activation-mode','../functions-employee-link/callable-error'].includes(name));
  return require(path.resolve(path.dirname(transportFilename),name));
};
transport._compile(fs.readFileSync(transportFilename,'utf8'),transportFilename);
const {createOrdinaryFieldHistoryCallableCandidate}=transport.exports;
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
const ACCOUNT='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const NOW=1800000000,KEY=Buffer.alloc(32,7);
const ordinary=(extra={})=>({formKey:'harness-checklist',formTitle:'Harness',documentData:{notes:'ordinary'},...extra});
const auth=(uid='A',extra={})=>({uid,token:{email:uid.toLowerCase()+'@example.invalid',email_verified:true,auth_time:NOW-10,iat:NOW-5,exp:NOW+100,...extra}});
const projectData=()=>({status:'active',memberUids:['A'],foremanUids:[]});
const request=(data,uid='A')=>({auth:auth(uid),data});
const list=(extra={})=>({scope:'project',projectId:'p',collection:'fieldForms',cursor:null,...extra});
const get=(extra={})=>({projectId:'p',collection:'fieldForms',id:'ordinary',...extra});
function fixture({role='employee',rows=[['projects/p/fieldForms/ordinary',ordinary()]],profile={},projectRow=projectData(),attempts=1}={}){
  const docs=new Map([['users/A',{role,...profile}],['users/B',{role:'employee'}],['projects/p',projectRow],['projects/other',projectData()],...rows]);
  const calls={auth:0,key:0,tx:0,queries:[],reads:[],writes:0};let now=NOW,mode='enabled',target='pal-safety-hub-staging';
  let userPatch={},failure=null;
  const ref=p=>({path:p});
  const snapshot=p=>({ref:ref(p),id:p.split('/').at(-1),exists:docs.has(p),data:()=>docs.get(p)});
  function query(kind,p){const q={kind,p,after:null,cap:null,orderBy:(field,order)=>{assert.equal(field,'__name__');assert.equal(order,'asc');return q;},
    startAfter:r=>{q.after=r.path;return q;},limit:cap=>{q.cap=cap;assert.equal(cap,20);return q;}};return q;}
  const db={doc:ref,collection:p=>query('collection',p),collectionGroup:p=>query('group',p),runTransaction:async callback=>{
    let result;for(let i=0;i<attempts;i++){
      calls.tx++;if(failure)throw failure;
      result=await callback({get:async r=>{
        if(r.kind){calls.queries.push({...r});const paths=[...docs.keys()].filter(p=>r.kind==='group'?p.split('/')[2]===r.p:p.startsWith(r.p+'/'))
          .filter(p=>!r.after||p>r.after).sort().slice(0,r.cap);return{size:paths.length,docs:paths.map(snapshot)};}
        calls.reads.push(r.path);return snapshot(r.path);
      }});
    }return result;
  }};
  const authApi={getUser:async uid=>{calls.auth++;return{uid,email:uid.toLowerCase()+'@example.invalid',emailVerified:true,disabled:false,
    tokensValidAfterTime:new Date((NOW-1000)*1000).toISOString(),...userPatch};}};
  const options={db,authApi,now:()=>now,readActivationMode:()=>mode,readProjectId:()=>target,
    readCursorKey:async()=>{calls.key++;return KEY;}};
  const service=createOrdinaryFieldHistory(options);
  return{docs,calls,db,authApi,options,service,setMode:v=>mode=v,setTarget:v=>target=v,setNow:v=>now=v,setUser:v=>userPatch=v,setFailure:v=>failure=v};
}
async function denied(promise,code='permission-denied'){
  await assert.rejects(promise,error=>error.code===code&&!/PRIVATE|secret|provider/.test(error.message));
}

test('anonymous, disabled and wrong-project requests deny before body/key/Auth/store dependencies',async()=>{
  for(const scenario of ['anonymous','disabled','wrong-project']){
    const f=fixture();let body=0;const r={auth:auth()};Object.defineProperty(r,'data',{enumerable:true,get(){body++;throw Error('PRIVATE');}});
    if(scenario==='anonymous')r.auth=null;if(scenario==='disabled')f.setMode('disabled');if(scenario==='wrong-project')f.setTarget('pal-safety-hub');
    await denied(f.service.list(r),scenario==='anonymous'?'unauthenticated':scenario==='disabled'?'failed-precondition':'permission-denied');
    assert.equal(body,0);assert.equal(f.calls.auth+f.calls.tx+f.calls.key,0);
  }
});

test('current exact UID/project reads preserve ordinary metadata/detail, not email or caller role authority',async()=>{
  const f=fixture();const page=await f.service.list(request(list()));
  assert.deepEqual(Object.keys(page),['items','nextCursor']);assert.equal(page.items.length,1);assert.equal(page.nextCursor,null);
  assert.equal(page.items[0].id,'ordinary');assert.equal(Object.hasOwn(page.items[0],'documentData'),false);
  const row=await f.service.get(request(get()));assert.equal(row.documentData.notes,'ordinary');
  row.documentData.notes='client edit';assert.equal(f.docs.get('projects/p/fieldForms/ordinary').documentData.notes,'ordinary');
  await denied(f.service.get(request(get(),'B')));
  await denied(f.service.list(request({...list(),role:'admin'})));
});

test('only current trusted Office/Admin profile permits cross-project ordinary browsing; flags and email do not',async()=>{
  for(const role of ['office','admin']){
    const f=fixture({role,projectRow:{status:'active',memberUids:[],foremanUids:[]}});
    assert.equal((await f.service.list(request(list({scope:'office',projectId:null})))).items.length,1);
    assert.equal((await f.service.get(request(get()))).id,'ordinary');
  }
  for(const profile of [{admin:true,isAdmin:true},{assignedProjectIds:['p']},{role:'Office'},{role:'office',accessLevel:'employee'}]){
    const f=fixture({profile});await denied(f.service.list(request(list({scope:'office',projectId:null}))));
  }
});

test('inactive/malformed profiles and projects, revoked/disabled/expired Auth all fail current checks',async()=>{
  for(const profile of [{disabled:true},{status:'pending'},{accountState:'disabled'},{uid:'B'},{role:'unknown'}]){
    await denied(fixture({profile}).service.get(request(get())));
  }
  for(const projectRow of [{status:'suspended',memberUids:['A'],foremanUids:[]},{status:'active',memberEmails:['a@example.invalid']},
    {status:'active',memberUids:['B'],foremanUids:[]},{status:'active',memberUids:['A','A'],foremanUids:[]}]){
    await denied(fixture({projectRow}).service.list(request(list())));
  }
  for(const patch of [{disabled:true},{emailVerified:false},{email:'other@example.invalid'},
    {tokensValidAfterTime:new Date(NOW*1000).toISOString()}]){const f=fixture();f.setUser(patch);await denied(f.service.get(request(get())));}
  await denied(fixture().service.get({auth:auth('A',{exp:NOW}),data:get()}));
});

test('incident/reserved/partial-marker/payroll/expense records never return contents or list metadata, including report-kind substitution',async()=>{
  const blocked=[ordinary({formKey:'incident-report'}),ordinary({formTitle:'Near Miss / Incident Report'}),ordinary({binding:null}),
    ordinary({formKey:'daily-payroll'}),ordinary({sourcePageId:'weekly-payroll'}),ordinary({formTitle:'Expense Report'})];
  for(const collection of ['fieldForms','reports']){
    const rows=blocked.map((row,i)=>['projects/p/'+collection+'/blocked-'+i,row]);
    rows.push(['projects/p/'+collection+'/s_'+'a'.repeat(64),ordinary()]);
    const f=fixture({role:'admin',rows});
    assert.equal((await f.service.list(request(list({collection})))).items.length,0);
    for(const [p] of rows)await denied(f.service.get(request(get({collection,id:p.split('/').at(-1)}))));
    assert.equal(f.calls.writes,0);
  }
});

test('full scanned page uses confidential actor/login/query-bound cursor, with exact continuation and no hidden identifiers',async()=>{
  const rows=Array.from({length:21},(_,i)=>['projects/p/fieldForms/record-'+String(i).padStart(2,'0'),i===19?ordinary({formKey:'incident-report'}):ordinary()]);
  const f=fixture({rows}),first=await f.service.list(request(list()));
  assert.equal(first.items.length,19);assert.equal(typeof first.nextCursor,'string');assert.equal(first.nextCursor.includes('record-19'),false);
  assert.equal(Buffer.from(first.nextCursor,'base64url').length,1052);
  const second=await f.service.list(request(list({cursor:first.nextCursor})));assert.equal(second.items[0].id,'record-20');assert.equal(second.nextCursor,null);
  for(const r of [list({collection:'reports',cursor:first.nextCursor}),list({projectId:'other',cursor:first.nextCursor}),
    list({scope:'office',projectId:null,cursor:first.nextCursor}),list({cursor:first.nextCursor.slice(0,-3)+'ABC'})])await denied(f.service.list(request(r)));
  await denied(f.service.list({auth:auth('A',{auth_time:NOW-1,iat:NOW}),data:list({cursor:first.nextCursor})}));
  f.docs.get('projects/p').memberUids.push('B');await denied(f.service.list(request(list({cursor:first.nextCursor}),'B')));
  f.setNow(NOW+101);await denied(f.service.list({auth:auth('A',{exp:NOW+1000}),data:list({cursor:first.nextCursor})}));
  assert.ok(KEY.every(v=>v===7)); // Reader zeroes its copy, not the provider's shared buffer.
});

test('transaction retries re-read current Auth/profile/project and cannot retain a previous allow',async()=>{
  const f=fixture({attempts:2});let count=0;
  f.authApi.getUser=async uid=>{count++;return{uid,email:'a@example.invalid',emailVerified:true,disabled:count>1,tokensValidAfterTime:new Date((NOW-1000)*1000).toISOString()};};
  await denied(f.service.get(request(get())));assert.equal(count,2);assert.equal(f.calls.tx,2);
});

test('provider errors including descriptor traps stay fixed, and private/oversized/missing/unknown data cannot return',async()=>{
  for(const error of [Error('PRIVATE provider secret'),new Proxy({},{getOwnPropertyDescriptor(){throw Error('PRIVATE');}})]){
    const f=fixture();f.setFailure(error);await denied(f.service.get(request(get())));
  }
  for(const row of [ordinary({documentData:{notes:'x'.repeat(150001)}}),ordinary({formKey:'unknown-template'}),ordinary({projectId:'other'})]){
    await denied(fixture({rows:[['projects/p/fieldForms/ordinary',row]]}).service.get(request(get())));
  }
  await denied(fixture().service.get(request(get({id:'missing'}))));
  for(const data of [get({id:'../private'}),{...get(),uid:'other'},get({collection:'incidentReviewerGrants'}),get({projectId:123})])await denied(fixture().service.get(request(data)));
});

test('candidate callable routes preserve exact caps and disabled/anonymous refusal before all service dependencies',async()=>{
  let dependencies=0;const trap=new Proxy({},{get(){dependencies++;throw Error('PRIVATE');}}),caps=[];
  const options={db:trap,authApi:trap,onCall:(v,handler)=>{caps.push(v);return handler;},HttpsError,now:()=>NOW,
    readActivationMode:()=> 'disabled',readProjectId:()=> 'pal-safety-hub-staging',readCursorKey:()=>{dependencies++;throw Error('PRIVATE');},
    serviceAccount:ACCOUNT,cursorSecret:{value(){dependencies++;throw Error('PRIVATE');}}};
  const routes=createOrdinaryFieldHistoryCallableCandidate(options);
  assert.deepEqual(Object.keys(routes),['listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1']);
  assert.deepEqual(caps[0],{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,
    serviceAccount:ACCOUNT,secrets:[options.cursorSecret]});
  for(const route of Object.values(routes)){
    const r={auth:auth()};Object.defineProperty(r,'data',{enumerable:true,get(){dependencies++;throw Error('PRIVATE');}});
    await assert.rejects(route(r),e=>e.code==='failed-precondition'&&!e.message.includes('PRIVATE'));
    await assert.rejects(route({auth:null}),e=>e.code==='unauthenticated');
  }
  assert.equal(dependencies,0);
  assert.throws(()=>createOrdinaryFieldHistoryCallableCandidate({...options,serviceAccount:'other'}));
});

test('actual browser controller, candidate transport, reader/session/project policies and crypto compose offline without legacy reads',async()=>{
  const f=fixture(),routes=createOrdinaryFieldHistoryCallableCandidate({...f.options,onCall:(_caps,handler)=>handler,HttpsError,
    serviceAccount:ACCOUNT,cursorSecret:{}}),states=[];
  const browserAuth={currentUser:{uid:'A'}};let observer,requests=0;
  const browser=createBrowserHistory({app:{options:{projectId:'pal-safety-hub-staging'}},auth:browserAuth,
    onAuthStateChanged:(_a,fn)=>{observer=fn;fn(browserAuth.currentUser);return()=>{};},readActivationMode:()=> 'enabled',getFunctions:()=>({}),
    httpsCallable:(_f,name)=>async data=>{requests++;return{data:await routes[name]({auth:auth(browserAuth.currentUser.uid),data})};},
    view:{clear:()=>states.push('clear'),unavailable:()=>states.push('unavailable'),renderList:rows=>states.push(rows),renderRecord:row=>states.push(row)}});
  assert.equal(requests,0);assert.equal(browser.select({scope:'project',projectId:'p',collection:'fieldForms'}),true);
  assert.equal((await browser.list()).status,'loaded');assert.equal(states.at(-1)[0].id,'ordinary');
  assert.equal((await browser.open(get())).status,'loaded');assert.equal(states.at(-1).documentData.notes,'ordinary');
  f.docs.set('projects/p/fieldForms/private',ordinary({formKey:'incident-report'}));
  assert.equal((await browser.open(get({id:'private'}))).status,'unavailable');assert.equal(states.at(-1),'unavailable');
  browserAuth.currentUser=null;observer(null);assert.equal(states.at(-1),'clear');
  await browser.list();assert.equal(requests,3);assert.equal(f.calls.writes,0);
});

test('all twelve ordinary safety/checklist/JHA types and daily reports keep positive list/detail paths; no source write occurs',async()=>{
  const types=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist',
    'respirator-checklist','demolition-safety-checklist','daily-safety-meeting','ai-daily-safety','weekly-toolbox-talk','jha-fireproofing','jha-uploaded'];
  const rows=types.map((formKey,i)=>['projects/p/fieldForms/r'+i,ordinary({formKey})]);
  const f=fixture({rows});assert.equal((await f.service.list(request(list()))).items.length,types.length);
  for(let i=0;i<types.length;i++)assert.equal((await f.service.get(request(get({id:'r'+i})))).formKey,types[i]);
  f.docs.set('projects/p/reports/report',{createdAt:{toDate:()=>new Date('2026-10-26T00:00:00.000Z')},summary:'ordinary daily report'});
  const report=(await f.service.list(request(list({collection:'reports'})))).items[0];
  assert.equal(report.formKey,'daily-report');assert.equal(report.submittedAt,'2026-10-26T00:00:00.000Z');
  assert.equal((await f.service.get(request(get({id:'report',collection:'reports'})))).documentData.summary,'ordinary daily report');
  assert.equal(f.calls.writes,0);
});

test('malformed/out-of-project/duplicate query pages fail closed instead of returning a partial authorized page',async()=>{
  for(const corrupt of [page=>({...page,size:21}),page=>({...page,size:0}),
    page=>({size:2,docs:[page.docs[0],page.docs[0]]}),
    page=>({size:1,docs:[{...page.docs[0],ref:{path:'projects/other/fieldForms/ordinary'}}]}),
    page=>({size:1,docs:[{...page.docs[0],id:'other'}]})]){
    const f=fixture(),run=f.db.runTransaction;
    f.db.runTransaction=(callback,options)=>run(tx=>callback({get:async r=>{const value=await tx.get(r);return r.kind?corrupt(value):value;}}),options);
    await denied(f.service.list(request(list())));
  }
  for(const key of [null,'a'.repeat(64),Buffer.alloc(31)]){
    const f=fixture(),service=createOrdinaryFieldHistory({...f.options,readCursorKey:async()=>key});
    await denied(service.list(request(list())));assert.equal(f.calls.tx,0);
  }
});

test('ordinary inactive/completed history remains read-only without weakening active-only linked-submission policy',async()=>{
  const {normalizeLinkedFieldProject}=require(project);
  for(const status of ['active','inactive','complete']){
    const row={...projectData(),status},f=fixture({projectRow:row});
    assert.equal((await f.service.get(request(get()))).id,'ordinary');
    assert.equal((await f.service.list(request(list()))).items.length,1);assert.equal(f.calls.writes,0);
    if(status!=='active')assert.throws(()=>normalizeLinkedFieldProject(row,'p'));
  }
  for(const extra of [{archived:true},{deleted:true}])await denied(fixture({projectRow:{...projectData(),...extra}}).service.get(request(get())));
});
