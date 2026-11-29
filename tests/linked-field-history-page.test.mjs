// Actual local page/Auth/workspace/controller/view composition with synthetic
// DOM/Auth/callable ports. No Firebase SDK, browser, network or token service.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
const compiled=new Map();
function load(name){
  if(compiled.has(name))return compiled.get(name);
  let source=read(name);const keys=[],values=[];
  source=source.replace(/^import \{([^}]+)\} from '\.\/([^']+)';\r?\n/gm,(_line,names,file)=>{
    const exports=load(file);for(const key of names.split(',').map(k=>k.trim())){keys.push(key);values.push(exports[key]);}return '';
  });
  const exports=[...source.matchAll(/export (?:function|const) (\w+)/g)].map(m=>m[1]);
  source=source.replace(/export (function|const) /g,'$1 ');
  const result=new Function(...keys,source+';return {'+exports.join(',')+'};')(...values);compiled.set(name,result);return result;
}
const {createLinkedFieldHistoryPage:create,PAL_LINKED_FIELD_HISTORY_MODE}=load('linked-field-history-page.js');
const id='s_'+'1'.padStart(64,'0'),next='s_'+(20).toString(16).padStart(64,'0');
const item={id,formKey:'incident-report',status:'needs-review',createdAt:{seconds:100,nanoseconds:0}};
const flush=()=>new Promise(resolve=>setImmediate(resolve));
async function until(predicate){
  for(let i=0;i<100&&!predicate();i++)await new Promise(resolve=>setTimeout(resolve,5));
  assert.ok(predicate(),'Expected explicit UI completion within bounded local fixture wait');
}
const require=createRequire(import.meta.url);
const {createLinkedFieldReconciliationCallableCandidate}=require('../functions/linked-field-reconciliation-callable-candidate');
const {createLinkedFieldCallableCandidate}=require('../functions/linked-field-callable-candidate');
function fixture(mode='enabled',project='pal-safety-hub-staging'){
  let renderHook=null;
  class Node{
    constructor(tag){this.tag=tag;this.nodeType=1;this.ownerDocument=document;this.children=[];this.textContent='';this.listeners={};}
    append(...nodes){this.children.push(...nodes);}
    replaceChildren(...nodes){this.children=nodes.flatMap(n=>n.tag==='#fragment'?n.children:[n]);}
    setAttribute(){}
    addEventListener(name,fn){this.listeners[name]=fn;}
    click(){if(!this.disabled)this.listeners.click?.();}
  }
  const document={createElement:tag=>{renderHook?.();return new Node(tag);},createDocumentFragment:()=>new Node('#fragment')};
  const root=new Node('section'),auth={currentUser:{uid:'actor-1'}},calls=[],bindings=[];
  let stops=0,provider=null;const observers=new Set();
  const options={root,app:{options:{projectId:project}},auth,
    onAuthStateChanged:(a,fn,err)=>{assert.equal(a,auth);const o={fn,err};observers.add(o);fn(auth.currentUser);return ()=>{observers.delete(o);stops++;};},
    getFunctions:(app,region)=>{bindings.push(region);return {};},
    httpsCallable:(_functions,name)=>{bindings.push(name);return async request=>{
      calls.push({name,request});if(provider)return provider(name,request);
      if(name==='listLinkedEmployeeFieldHistoryV1')return {data:{scope:request.scope,
        items:request.after===null?Array.from({length:20},(_,i)=>({...item,id:'s_'+(i+1).toString(16).padStart(64,'0')})):
          [{...item,id:'s_'+(21).toString(16).padStart(64,'0')}],nextAfter:request.after===null?next:null}};
      if(name==='getLinkedEmployeeFieldRecordV1')return {data:{...item,id:request.submissionId,documentData:{incident_description:'Private synthetic incident'}}};
      throw Error('mutation must not dispatch');
    };},readActivationMode:()=>mode};
  const all=()=>{const rows=[];const visit=n=>{rows.push(n);n.children.forEach(visit);};visit(root);return rows;};
  return {root,auth,calls,bindings,options,all,mode:value=>{mode=value;},provider:value=>{provider=value;},hook:value=>{renderHook=value;},
    changed:user=>{auth.currentUser=user;for(const o of [...observers])o.fn(user);},error:()=>{for(const o of [...observers])o.err?.();},stops:()=>stops};
}
test('disabled-page recovery composes saved request, explicit read-only confirmation and authorized history without a second submission',async()=>{
  const h=pendingFixture(),seed=serverRecoveryClient(h);seed.select('harness-checklist');await seed.api.begin(h.body());seed.close();
  const f=fixture();f.auth.currentUser={uid:'auth-1'};
  const raw={...h.routes,...createLinkedFieldReconciliationCallableCandidate(h.options),...createLinkedFieldCallableCandidate(h.options)};
  const submissionId=h.f.targetRows().find(([p])=>p.includes('/fieldForms/'))[0].split('/').at(-1);
  f.provider(async(name,data)=>{
    const auth=h.auth(f.auth.currentUser.uid);
    if(name==='listLinkedEmployeeFieldHistoryV1'){
      // Synthetic catalog projection of an actual authorized read; not query/index qualification.
      const r=await raw.getLinkedEmployeeFieldRecordV1({auth,data:{projectId:data.projectId,submissionId}});
      return {data:{scope:'mine',items:[{id:r.id,formKey:r.formKey,status:r.status,createdAt:r.createdAt}],nextAfter:null}};
    }
    assert.ok(raw[name]);return {data:await raw[name]({auth,data})};
  });
  const page=create(f.options),button=label=>f.all().find(n=>n.textContent===label);
  assert.equal(f.calls.length,0);assert.equal(page.selectProject('project-1'),true);
  button('Recover: Harness checklist').click();assert.equal(f.calls.length,0);
  button('List saved requests').click();await flush();button('Open saved request').click();await flush();
  await until(()=>button('Verify opened request'));
  button('Verify opened request').click();await until(()=>button('Confirmed submission'));
  assert.deepEqual(f.calls.map(c=>c.name),['listLinkedFieldPendingV1','getLinkedFieldPendingV1',
    'getLinkedFieldPendingV1','getLinkedFieldPendingV1','reconcileLinkedEmployeeFieldSubmissionV1','getLinkedFieldPendingV1']);
  button('My linked forms').click();await flush();assert.equal(f.calls.at(-1).name,'listLinkedEmployeeFieldHistoryV1');
  assert.ok(button('Harness checklist'));button('Harness checklist').click();await flush();
  assert.equal(f.calls.at(-1).name,'getLinkedEmployeeFieldRecordV1');
  assert.equal(f.calls.some(c=>c.name==='submitLinkedEmployeeFieldFormV2'||c.name==='prepareLinkedFieldPendingV1'),false);
  page.close();assert.equal(f.stops(),4);
});

test('recovery chooser covers only seven accepted inspections; selection and lifecycle events never automatically list or send',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');
  const forms=f.all().filter(n=>n.textContent.startsWith('Recover: '));assert.equal(forms.length,7);
  for(const b of forms){b.click();assert.ok(f.all().some(n=>n.textContent==='List saved requests'));assert.equal(f.calls.length,0);}
  f.provider(()=>({data:{items:[],nextAfter:null}}));
  for(const b of forms){b.click();f.all().find(n=>n.textContent==='List saved requests').click();await flush();}
  assert.deepEqual(f.calls.map(c=>[c.name,c.request.formType]),[
    'harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
    'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'
  ].map(type=>['listLinkedFieldPendingV1',type]));
  assert.ok(f.calls.every(c=>c.request.projectId==='project-1'&&c.request.after===null));
  const count=f.calls.length;
  const old=f.all().find(n=>n.textContent==='List saved requests');
  for(const user of [{uid:'actor-1'},null,{uid:'actor-2'},{uid:'actor-1'}]){
    f.changed(user);assert.ok(!f.all().some(n=>n.textContent==='Saved inspection requests'));old.click();await flush();
    assert.equal(f.calls.length,count);assert.ok(forms.every(b=>b.disabled));
  }
  page.selectProject('project-2');old.click();await flush();assert.equal(f.calls.length,count);
  page.close();forms[0].click();await flush();assert.equal(f.calls.length,count);
});

test('late saved payload and failures cannot restore old recovery controls after project or account replacement',async()=>{
  for(const transition of ['project','account','activation','close']){
    const h=pendingFixture();await h.invoke('prepareLinkedFieldPendingV1',h.body());
    const f=fixture();f.auth.currentUser={uid:'auth-1'};
    f.provider(async(name,data)=>({data:await h.routes[name]({auth:h.auth('auth-1'),data})}));
    const page=create(f.options);page.selectProject('project-1');f.all().find(n=>n.textContent==='Recover: Harness checklist').click();
    f.all().find(n=>n.textContent==='List saved requests').click();await flush();
    let resolve;f.provider(()=>new Promise(done=>{resolve=done;}));f.all().find(n=>n.textContent==='Open saved request').click();
    const reply=await h.invoke('getLinkedFieldPendingV1',f.calls.at(-1).request);
    if(transition==='project')page.selectProject('project-2');
    if(transition==='account'){f.changed({uid:'actor-2'});page.selectProject('project-2');}
    if(transition==='activation'){f.mode('disabled');page.activationChanged();}
    if(transition==='close')page.close();
    const count=f.calls.length;resolve({data:reply});await flush();
    assert.ok(!f.all().some(n=>n.textContent==='Verify opened request'||n.textContent==='Synthetic inspector'));
    assert.equal(f.calls.length,count);page.close();
  }
});

test('malformed and denied recovery replies stay fixed, never resend or erase the separate history view',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  assert.ok(f.all().some(n=>n.textContent==='Incident report'));
  for(const reply of [{data:{items:'PRIVATE bad',nextAfter:null}},new Error('PRIVATE transport')]){
    f.all().find(n=>n.textContent==='Recover: Harness checklist').click();
    f.provider(()=>{if(reply instanceof Error)throw reply;return reply;});
    f.all().find(n=>n.textContent==='List saved requests').click();await flush();
    assert.ok(f.all().some(n=>n.textContent==='Incident report'));assert.ok(!f.all().some(n=>n.textContent.includes('PRIVATE')));
  }
  assert.equal(f.calls.length,3);assert.equal(f.calls.filter(c=>c.name==='listLinkedFieldPendingV1').length,2);page.close();
});

test('recovery binding failure retires the whole page and existing observer without requests or provider details',()=>{
  const f=fixture(),bind=f.options.httpsCallable;
  f.options.httpsCallable=(service,name)=>{if(name==='listLinkedFieldPendingV1')throw Error('PRIVATE binding');return bind(service,name);};
  const page=create(f.options);assert.equal(page.selectProject('project-1'),false);assert.equal(f.calls.length,0);assert.equal(f.stops(),1);
  assert.ok(f.all().filter(n=>n.tag==='button').every(n=>n.disabled));assert.ok(!f.all().some(n=>n.textContent.includes('PRIVATE')));
  page.close();assert.equal(f.stops(),1);
});

test('checked-in release gate and Production/unknown routes make no SDK binding, observer or request',()=>{
  assert.equal(PAL_LINKED_FIELD_HISTORY_MODE,'disabled');
  for(const [mode,project] of [['disabled','pal-safety-hub-staging'],['enabled','pal-safety-hub'],['enabled','unknown']]){
    const f=fixture(mode,project);let observed=0;f.options.onAuthStateChanged=()=>{observed++;throw Error('must not observe');};
    const page=create(f.options);assert.equal(page.selectProject('project-1'),false);
    assert.equal(f.bindings.length,0);assert.equal(f.calls.length,0);assert.equal(observed,0);
    assert.ok(f.all().filter(n=>n.tag==='button').every(n=>n.disabled));page.close();
  }
});
test('explicit project and scope clicks bind exact Staging ports; list/detail/more use fresh selectors only',async()=>{
  const f=fixture(),page=create(f.options);assert.equal(f.calls.length,0);
  assert.deepEqual(f.bindings,['us-central1','listLinkedEmployeeFieldHistoryV1','getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1',
    'us-central1','getIncidentReviewerAssignmentStatusV1',
    'us-central1','prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1',
    'us-central1','submitLinkedEmployeeFieldFormV2','reconcileLinkedEmployeeFieldSubmissionV1']);
  assert.equal(page.selectProject('project-1'),true);assert.equal(f.calls.length,0);
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  assert.deepEqual(f.calls[0],{name:'listLinkedEmployeeFieldHistoryV1',request:{projectId:'project-1',scope:'mine',after:null}});
  f.all().find(n=>n.textContent==='More records').click();await flush();
  assert.deepEqual(f.calls[1].request,{projectId:'project-1',scope:'mine',after:next});
  f.all().find(n=>n.textContent==='Incident report').click();await flush();
  assert.deepEqual(f.calls[2],{name:'getLinkedEmployeeFieldRecordV1',request:{projectId:'project-1',submissionId:'s_'+(21).toString(16).padStart(64,'0')}});
  assert.ok(f.all().some(n=>n.textContent==='Private synthetic incident'));
  page.selectProject(null);assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));page.close();
});
test('signout clears actual private view and detaches old selection without role/email/legacy fallback',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  const old=f.all().find(n=>n.textContent==='Incident report');old.click();await flush();
  assert.ok(f.all().some(n=>n.textContent==='Private synthetic incident'));
  f.changed(null);assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
  const count=f.calls.length;old.click();f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  assert.equal(f.calls.length,count);assert.equal(page.selectProject('project-1'),false);page.close();
});
test('project change and teardown ignore late private replies and obsolete buttons',async()=>{
  for(const action of ['project','close']){
    const f=fixture(),page=create(f.options);page.selectProject('project-1');let resolve;
    f.provider(()=>new Promise(done=>{resolve=done;}));
    const button=f.all().find(n=>n.textContent==='My linked forms');button.click();
    if(action==='close'){page.close();page.close();assert.equal(f.stops(),4);}else page.selectProject('project-2');
    resolve({data:{scope:'mine',items:[item],nextAfter:null}});await flush();
    assert.ok(!f.all().some(n=>n.textContent==='Incident report'));
    if(action==='close'){const count=f.calls.length;button.click();assert.equal(f.calls.length,count);}
    page.close();
  }
});
test('denial, Auth observer error and activation removal clear detail without retry or raw provider output',async()=>{
  for(const action of ['denial','auth-error','mode']){
    const f=fixture(),page=create(f.options);page.selectProject('project-1');
    f.all().find(n=>n.textContent==='My linked forms').click();await flush();
    f.all().find(n=>n.textContent==='Incident report').click();await flush();
    const count=f.calls.length;
    if(action==='auth-error')f.error();
    else {if(action==='mode')f.mode('disabled');else f.provider(()=>{throw Error('sensitive-token-path');});
      f.all().find(n=>n.textContent==='My linked forms').click();await flush();}
    assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
    assert.ok(!f.all().some(n=>n.textContent.includes('sensitive-token-path')));
    assert.equal(f.calls.length,count+(action==='denial'?1:0));page.close();
  }
});
test('page source retains disabled gate, precise hooks and ordinary forms; inline module parses without execution',()=>{
  const html=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  assert.equal((html.match(/id="linked-field-secure-history"/g)||[]).length,1);
  assert.match(html,/if \(PAL_IS_STAGING\)[\s\S]*createLinkedFieldHistoryPage/);
  assert.match(html,/readActivationMode:\(\)=>PAL_LINKED_FIELD_HISTORY_MODE/);
  assert.match(html,/async function openProject\(id, data\) \{\s*closeProtectedPayrollReview\(\);\s*linkedFieldHistoryPage\?\.selectProject\(null\)/);
  assert.ok(/currentProject = \{ \.\.\.data, id \};\s*linkedFieldHistoryPage\?\.selectProject\(id\)/.test(html),
    'Authoritative selected project ID must follow stored data, before the history selection hook.');
  assert.match(html,/function backToProjects\(\) \{\s*closeProtectedPayrollReview\(\);\s*linkedFieldHistoryPage\?\.selectProject\(null\)/);
  assert.match(html,/window.addEventListener\('pagehide', \(\) => linkedFieldHistoryPage\?\.close\(\)/);
  for(const name of ['loadProjectFieldForms','saveProjectNotes','openProjectJhaChecklist','loadSafetyRecordFieldForms'])assert.ok(html.includes('function '+name+'('));
  const inline=[...html.matchAll(/<script type="module">([\s\S]*?)<\/script>/g)].map(m=>m[1]);assert.ok(inline.length>0);
  for(const source of inline)execFileSync(process.execPath,['--check','--input-type=module'],{input:source,timeout:5000,stdio:['pipe','pipe','pipe']});
  assert.doesNotMatch(read('linked-field-history-page.js'),/innerHTML|localStorage|sessionStorage|fetch\(|getDocs|collectionGroup|\.changeReviewer\(/);
});
test('observed account changes invalidate pending status and require explicit project reselection',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');let resolve;
  f.provider(()=>new Promise(done=>{resolve=done;}));
  const button=f.all().find(n=>n.textContent==='My linked forms');button.click();
  f.changed({uid:'actor-2'});assert.equal(button.disabled,true);
  resolve({data:{scope:'mine',items:[item],nextAfter:null}});await flush();
  assert.ok(!f.all().some(n=>n.textContent==='Secure history loaded.'||n.textContent==='Incident report'));
  assert.equal(f.calls.length,1);assert.equal(page.selectProject('project-1'),true);page.close();
});
test('live Auth change during actual catalog construction clears obsolete metadata even before observer delivery',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');let fired=false;
  f.hook(()=>{if(!fired){fired=true;f.auth.currentUser={uid:'different-actor'};}});
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  assert.equal(fired,true);assert.equal(f.calls.length,1);
  assert.ok(!f.all().some(n=>n.textContent==='Incident report'||n.textContent==='Secure history loaded.'));
  page.close();
});

test('page reviewer controls explicitly check then CAS grant and revoke without content requests or automatic refresh',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');let state='absent',version=0;
  f.provider((name,body)=>{
    if(name==='getIncidentReviewerAssignmentStatusV1')return {data:{state,version,correlationId:body.correlationId}};
    assert.equal(name,'changeIncidentReviewerV1');assert.equal(body.expectedVersion,version);state=body.action==='grant'?'active':'revoked';version++;
    return {data:{status:'recorded',action:body.action,version,correlationId:body.correlationId}};
  });
  const inputs=f.all().filter(n=>n.tag==='input'),check=f.all().find(n=>n.textContent==='Check reviewer assignment');
  inputs[0].value=id;inputs[1].value='reviewer-1';assert.equal(f.calls.length,0);check.click();await flush();
  assert.equal(f.calls[0].name,'getIncidentReviewerAssignmentStatusV1');assert.equal(f.calls[0].request.projectId,'project-1');
  f.all().find(n=>n.textContent==='Grant reviewer access').click();await flush();assert.equal(f.calls.length,2);
  assert.equal(f.calls[1].request.expectedVersion,0);assert.match(f.calls[1].request.idempotencyKey,/^[a-f0-9-]{36}$/);
  assert.ok(f.all().some(n=>n.textContent.includes('Check the assignment again before another action')));
  check.click();await flush();f.all().find(n=>n.textContent==='Revoke reviewer access').click();await flush();
  assert.equal(f.calls[3].request.expectedVersion,1);assert.equal(version,2);assert.equal(f.calls.length,4);
  assert.notEqual(f.calls[1].request.idempotencyKey,f.calls[3].request.idempotencyKey);page.close();
});

test('page reviewer input edits Auth/project transitions and detached controls invalidate selection without silent calls',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');
  f.provider((_name,r)=>({data:{state:'active',version:3,correlationId:r.correlationId}}));
  const inputs=f.all().filter(n=>n.tag==='input'),check=f.all().find(n=>n.textContent==='Check reviewer assignment');
  const load=async()=>{inputs[0].value=id;inputs[1].value='reviewer-1';check.click();await flush();return f.all().find(n=>n.textContent==='Revoke reviewer access');};
  let old=await load();inputs[1].value='different';inputs[1].listeners.input();old.click();await flush();assert.equal(f.calls.length,1);
  old=await load();f.changed(null);old.click();await flush();assert.equal(f.calls.length,2);assert.ok(inputs.every(n=>n.value===''));
  f.changed({uid:'actor-2'});page.selectProject('project-2');old=await load();assert.equal(f.calls.at(-1).request.projectId,'project-2');
  page.selectProject(null);old.click();await flush();assert.equal(f.calls.length,3);assert.ok(inputs.every(n=>n.value===''));
  page.close();check.click();await flush();assert.equal(f.calls.length,3);
});

test('page reviewer stale lookup cannot replace new account status and lost mutation reply is not retried',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');let resolve;
  f.provider(()=>new Promise(done=>{resolve=done;}));const inputs=f.all().filter(n=>n.tag==='input'),check=f.all().find(n=>n.textContent==='Check reviewer assignment');
  inputs[0].value=id;inputs[1].value='reviewer-1';check.click();
  const oldRequest=f.calls[0].request;f.changed({uid:'actor-2'});page.selectProject('project-2');
  f.provider((_name,r)=>({data:{state:'revoked',version:6,correlationId:r.correlationId}}));inputs[0].value=id;inputs[1].value='reviewer-2';check.click();await flush();
  resolve({data:{state:'active',version:1,correlationId:oldRequest.correlationId}});await flush();
  assert.ok(f.all().some(n=>n.textContent==='Version: 6'));assert.ok(!f.all().some(n=>n.textContent==='Version: 1'));
  f.provider(()=>{throw Error('private committed-response-lost');});f.all().find(n=>n.textContent==='Grant reviewer access').click();await flush();
  assert.equal(f.calls.length,3);assert.ok(f.all().some(n=>n.textContent.startsWith('Change not confirmed.')));
  assert.ok(!f.all().some(n=>n.textContent.includes('private committed')));assert.ok(!f.all().some(n=>n.textContent==='Grant reviewer access'));page.close();
});

test('reviewer nonce callback Auth reentry cannot dispatch or render an old selector under a newly selected account',async()=>{
  const f=fixture(),page=create(f.options);page.selectProject('project-1');
  f.provider((_name,r)=>({data:{state:'absent',version:0,correlationId:r.correlationId}}));
  const inputs=f.all().filter(n=>n.tag==='input'),check=f.all().find(n=>n.textContent==='Check reviewer assignment');
  inputs[0].value=id;inputs[1].value='reviewer-1';
  const descriptor=Object.getOwnPropertyDescriptor(globalThis,'crypto'),crypto=globalThis.crypto;let once=true;
  try{
    Object.defineProperty(globalThis,'crypto',{configurable:true,value:{randomUUID(){
      if(once){once=false;f.changed({uid:'actor-2'});page.selectProject('project-1');}return crypto.randomUUID();
    }}});
    check.click();await flush();assert.equal(once,false);assert.equal(f.calls.length,0);
    assert.ok(!f.all().some(n=>n.textContent==='No recorded assignment'||n.textContent==='Grant reviewer access'));
  }finally{Object.defineProperty(globalThis,'crypto',descriptor);page.close();}
});

test('Auth transition during reviewer selector clearing invalidates the old page project selection',()=>{
  const f=fixture(),page=create(f.options),input=f.all().find(n=>n.tag==='input');let value='',once=true;
  Object.defineProperty(input,'value',{configurable:true,get:()=>value,set:next=>{
    value=next;if(once){once=false;f.changed({uid:'actor-2'});}
  }});
  assert.equal(page.selectProject('project-1'),false);assert.equal(f.calls.length,0);
  assert.ok(f.all().filter(n=>['My linked forms','Completed project inspections','Incidents assigned to me'].includes(n.textContent)).every(n=>n.disabled));
  assert.equal(page.selectProject('project-2'),true);assert.equal(f.calls.length,0);page.close();
});

test('reviewer random-ID provider failure denies before lookup or mutation and restores no cached action',async()=>{
  for(const stage of ['lookup','mutation']){
    const f=fixture(),page=create(f.options);page.selectProject('project-1');
    f.provider((_name,r)=>({data:{state:'absent',version:0,correlationId:r.correlationId}}));
    const inputs=f.all().filter(n=>n.tag==='input'),check=f.all().find(n=>n.textContent==='Check reviewer assignment');
    inputs[0].value=id;inputs[1].value='reviewer-1';
    if(stage==='mutation'){check.click();await flush();}
    const descriptor=Object.getOwnPropertyDescriptor(globalThis,'crypto'),before=f.calls.length;
    try{
      Object.defineProperty(globalThis,'crypto',{configurable:true,value:{randomUUID(){throw Error('private provider/path');}}});
      (stage==='lookup'?check:f.all().find(n=>n.textContent==='Grant reviewer access')).click();await flush();
      assert.equal(f.calls.length,before);assert.ok(!f.all().some(n=>n.textContent==='Grant reviewer access'));
      assert.ok(f.all().some(n=>n.textContent==='Reviewer assignment is unavailable.'));
      assert.ok(!f.all().some(n=>n.textContent.includes('private provider')));
    }finally{Object.defineProperty(globalThis,'crypto',descriptor);page.close();}
  }
});

function accountReply(name,request,label){
  if(name==='listLinkedEmployeeFieldHistoryV1')return {data:{scope:request.scope,
    items:Array.from({length:20},(_,i)=>({...item,id:'s_'+(100+i).toString(16).padStart(64,'0')})),
    nextAfter:'s_'+(119).toString(16).padStart(64,'0')}};
  if(name==='getLinkedEmployeeFieldRecordV1')return {data:{...item,id:request.submissionId,documentData:{incident_description:label}}};
  throw Error('mutation must not dispatch');
}
function assertSamePage(f,nodes,texts){
  const current=f.all();assert.equal(current.length,nodes.length);
  for(let i=0;i<nodes.length;i++){assert.equal(current[i],nodes[i]);assert.equal(current[i].textContent,texts[i]);}
}
test('cross-account composed page preserves B content and status after obsolete A list/detail success or failure',async()=>{
  for(const pendingKind of ['list','detail'])for(const transition of ['switch','signout-switch'])for(const outcome of ['success','failure'])for(const currentView of ['catalog','detail']){
    const f=fixture(),page=create(f.options);page.selectProject('project-a');
    f.all().find(n=>n.textContent==='My linked forms').click();await flush();
    f.all().find(n=>n.textContent==='Incident report').click();await flush();
    assert.ok(f.all().some(n=>n.textContent==='Private synthetic incident'));
    let resolve,reject,oldRequest,oldName;
    // Opening detail intentionally invalidates/removes its catalog controls.
    // Explicitly reload the list before beginning a second detail request.
    if(pendingKind==='detail'){f.all().find(n=>n.textContent==='My linked forms').click();await flush();}
    f.provider((name,request)=>{oldName=name;oldRequest=request;return new Promise((yes,no)=>{resolve=yes;reject=no;});});
    f.all().find(n=>n.tag==='button'&&n.textContent===(pendingKind==='list'?'My linked forms':'Incident report')).click();await flush();
    assert.equal(oldName,pendingKind==='list'?'listLinkedEmployeeFieldHistoryV1':'getLinkedEmployeeFieldRecordV1');
    const countBeforeTransition=f.calls.length;
    if(transition==='signout-switch'){
      f.changed(null);assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
      assert.equal(page.selectProject('project-b'),false);
    }
    f.changed({uid:'actor-b'});await flush();
    assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
    assert.equal(f.calls.length,countBeforeTransition);
    assert.equal(f.all().find(n=>n.textContent==='My linked forms').disabled,true);
    f.provider((name,request)=>accountReply(name,request,'B current private content'));
    assert.equal(page.selectProject('project-b'),true);assert.equal(f.calls.length,countBeforeTransition);
    f.all().find(n=>n.textContent==='My linked forms').click();await flush();
    if(currentView==='detail'){
      f.all().find(n=>n.tag==='button'&&n.textContent==='Incident report').click();await flush();
      assert.ok(f.all().some(n=>n.textContent==='B current private content'));
    }else assert.ok(f.all().some(n=>n.textContent==='More records'));
    assert.ok(f.all().some(n=>n.textContent==='Secure history loaded.'));
    const nodes=f.all(),texts=nodes.map(n=>n.textContent),calls=f.calls.length;
    if(outcome==='success')resolve(accountReply(oldName,oldRequest,'A obsolete private content'));
    else reject(Error('sensitive A token/path'));
    await flush();await flush();assertSamePage(f,nodes,texts);assert.equal(f.calls.length,calls);
    assert.ok(!f.all().some(n=>n.textContent.includes('A obsolete')||n.textContent.includes('sensitive A')));
    assert.ok(f.calls.slice(countBeforeTransition).every(c=>c.request.projectId==='project-b'));page.close();
  }
});
test('failed B refresh after account change never retains A private content and makes no automatic retry',async()=>{
  for(const transition of ['switch','signout-switch']){
    const f=fixture(),page=create(f.options);page.selectProject('project-a');
    f.all().find(n=>n.textContent==='My linked forms').click();await flush();
    f.all().find(n=>n.textContent==='Incident report').click();await flush();
    assert.ok(f.all().some(n=>n.textContent==='Private synthetic incident'));
    const before=f.calls.length;if(transition==='signout-switch')f.changed(null);
    f.changed({uid:'actor-b'});assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
    f.provider(()=>Promise.reject(Error('sensitive B credential/path')));
    assert.equal(page.selectProject('project-b'),true);await flush();assert.equal(f.calls.length,before);
    f.all().find(n=>n.textContent==='My linked forms').click();
    assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'));
    await flush();await flush();
    assert.equal(f.calls.length,before+1);assert.equal(f.calls.at(-1).request.projectId,'project-b');
    assert.ok(f.all().some(n=>n.textContent==='Secure history is unavailable.'));
    assert.ok(!f.all().some(n=>n.textContent==='Private synthetic incident'||n.textContent.includes('sensitive B')));page.close();
  }
});
test('detached catalog controls cannot dispatch old record or cursor after B selection re-enables current controls',async()=>{
  for(const currentView of ['catalog','detail']){
  const f=fixture(),page=create(f.options);page.selectProject('project-a');
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  const oldRecord=f.all().find(n=>n.textContent==='Incident report'),oldMore=f.all().find(n=>n.textContent==='More records');
  f.changed({uid:'actor-b'});
  f.provider((name,request)=>accountReply(name,request,'B current private content'));
  assert.equal(page.selectProject('project-b'),true);
  assert.equal(f.all().find(n=>n.textContent==='My linked forms').disabled,false);
  f.all().find(n=>n.textContent==='My linked forms').click();await flush();
  if(currentView==='detail'){
    f.all().find(n=>n.tag==='button'&&n.textContent==='Incident report').click();await flush();
    assert.ok(f.all().some(n=>n.textContent==='B current private content'));
  }else assert.ok(f.all().some(n=>n.textContent==='More records'));
  const nodes=f.all(),texts=nodes.map(n=>n.textContent),calls=f.calls.length;
  oldRecord.click();oldMore.click();await flush();await flush();
  assert.equal(f.calls.length,calls);assertSamePage(f,nodes,texts);page.close();
  }
});

test('page clear failure retires retained controls during project replacement', async () => {
  const f = fixture();
  const proto = Object.getPrototypeOf(f.root);
  assert.notEqual(proto, Object.getPrototypeOf(fixture().root), 'Fault injection must own an isolated prototype');
  const original = proto.replaceChildren;
  let page, target = null, armed = false, injected = false;

  // Installed before create(): views capture bound replacement methods.
  proto.replaceChildren = function (...nodes) {
    if (armed && this === target && nodes.length === 0 && !injected) {
      injected = true;
      throw Error('PRIVATE_DOM_FAILURE');
    }
    return original.apply(this, nodes);
  };

  const button = label => {
    const matches = f.all().filter(
      n => n.tag === 'button' && n.textContent === label
    );
    assert.ok(matches.length > 0, `Missing button: ${label}`);
    return matches[0];
  };
  const hasButton = label => f.all().some(
    n => n.tag === 'button' && n.textContent === label
  );
  const descendants = node => [
    node, ...node.children.flatMap(descendants)
  ];

  try {
    page = create(f.options);
    page.selectProject('project-a');

    const scope = button('My linked forms');
    assert.equal(scope.disabled, false);
    scope.click();
    await until(() => hasButton('Incident report') && hasButton('More records'));
    await flush();

    const oldRecord = button('Incident report');
    const oldMore = button('More records');
    oldRecord.click();
    await until(() => f.all().some(
      n => n.textContent === 'Private synthetic incident'
    ));
    await flush();

    const recover = button('Recover: Harness checklist');
    recover.click();
    await until(() => hasButton('List saved requests'));
    await flush();
    const oldList = button('List saved requests');

    // Find the current detail root by rendered meaning, not child position.
    const roots = f.root.children.filter(n =>
      n.tag === 'div' &&
      n.children.some(child =>
        child.tag === 'h2' && child.textContent === 'Incident report'
      ) &&
      descendants(n).some(child =>
        child.tag === 'dd' &&
        child.textContent === 'Private synthetic incident'
      )
    );
    assert.equal(roots.length, 1, 'Expected one rendered detail root');
    target = roots[0];

    const before = f.calls.length;
    armed = true;
    page.selectProject('project-b'); // Deliberately do not assert its return.
    await flush();

    assert.equal(injected, true, 'Actual captured clear must hit the fault');

    // Required safety invariants, not assumed passing behavior.
    oldRecord.click();
    oldMore.click();
    oldList.click();
    recover.click();
    scope.click();
    await flush();
    await flush();

    assert.equal(f.calls.length, before, 'No retired control may dispatch');
    assert.ok(f.all().some(
      n => n.textContent === 'Secure history is unavailable.'
    ));
    assert.ok(!f.all().some(
      n => n.textContent === 'Secure history loaded.'
    ));
    assert.ok(!f.all().some(
      n => n.textContent.includes('PRIVATE_DOM_FAILURE')
    ));
  } finally {
    armed = false;
    try {
      page?.close(); // Cleanup only; no idempotency/count assertion.
    } finally {
      // Restored even if cleanup throws.
      proto.replaceChildren = original;
    }
  }
});
