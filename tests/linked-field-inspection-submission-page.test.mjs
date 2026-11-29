// Real LOCAL adapter/server policies; injected Auth/RPC/DB, not browser/SDK/HTTP.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createLinkedFieldInspectionSubmissionPage as create,isLinkedInspection,PAL_LINKED_INSPECTION_SUBMISSION_MODE} from '../assets/js/linked-field-inspection-submission-page.js';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {serverRecoveryClient} from './helpers/linked-field-server-recovery-client.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionCallableCandidate}=require('../functions/linked-field-callable-candidate');
const {createLinkedFieldReconciliationCallableCandidate}=require('../functions/linked-field-reconciliation-callable-candidate');
const SUBMIT='submitLinkedEmployeeFieldFormV2',PREP='prepareLinkedFieldPendingV1';
const forms=['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
  'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
function fixture(type=forms[0]){
  const h=pendingFixture(),auth={currentUser:{uid:'auth-1'}},observers=new Set(),calls=[],bindings=[];
  let mode='enabled',project='pal-safety-hub-staging',serial=0,intercept=async(_name,value)=>value,readHook=null,idHook=null;
  let selection={form:{nodeType:1},formType:type,projectId:'project-1'};
  const raw={...h.routes,...createLinkedFieldSubmissionCallableCandidate(h.options),...createLinkedFieldReconciliationCallableCandidate(h.options)};
  const options={app:{options:{get projectId(){return project;}}},auth,
    readActivationMode:()=>mode,
    onAuthStateChanged:(_auth,next,error)=>{const o={next,error};observers.add(o);next(auth.currentUser);return()=>observers.delete(o);},
    getFunctions:(app,region)=>{assert.equal(app,options.app);assert.equal(region,'us-central1');bindings.push(region);return{};},
    httpsCallable:(_f,name)=>{bindings.push(name);return async data=>{calls.push({name,data});const r=await raw[name]({auth:h.auth(auth.currentUser.uid),data});return {data:await intercept(name,r)};};},
    newId:()=>{idHook?.();return 'page-operation-'+(++serial);},
    readSelection:()=>{readHook?.();return selection;}};
  return {h,auth,observers,calls,bindings,options,create:()=>create(options),
    input:()=>({form:selection.form,formType:selection.formType,boundedFormPayload:h.body(selection.formType).boundedFormPayload}),
    emit:user=>{auth.currentUser=user;for(const o of [...observers])o.next(user);},
    select:value=>{selection=value;},selection:()=>selection,intercept:fn=>intercept=fn,readHook:fn=>readHook=fn,idHook:fn=>idHook=fn,
    mode:value=>mode=value,project:value=>project=value};
}

test('disabled gate and non-Staging app refuse before provider/observer construction or request',()=>{
  assert.equal(PAL_LINKED_INSPECTION_SUBMISSION_MODE,'disabled');
  for(const [mode,project] of [['disabled','pal-safety-hub-staging'],['enabled','pal-safety-hub'],['enabled','unknown']]){
    const f=fixture();f.mode(mode);f.project(project);assert.throws(f.create,/^Error: FIELD_INSPECTION_SUBMISSION_UNAVAILABLE$/);
    assert.equal(f.observers.size,0);assert.equal(f.bindings.length,0);assert.equal(f.calls.length,0);
  }
});

test('seven ordinary forms save exact request atomically before one submit; repeated or edited attempts cannot dispatch again',async()=>{
  for(const type of forms){
    const f=fixture(type),page=f.create(),body=f.input(),original=structuredClone(body.boundedFormPayload);
    assert.equal(f.calls.length,0);assert.equal(f.observers.size,3);assert.equal(isLinkedInspection(type,type),true);
    const result=await page.submit(body);assert.equal(result.status,'acknowledged');
    assert.equal(f.calls.filter(c=>c.name===PREP).length,1);assert.equal(f.calls.filter(c=>c.name===SUBMIT).length,1);
    assert.ok(f.calls.findIndex(c=>c.name===PREP)<f.calls.findIndex(c=>c.name===SUBMIT));
    assert.equal(f.h.rows().length,2);assert.equal(f.h.f.targetRows().length,3);
    assert.deepEqual(f.calls.find(c=>c.name===SUBMIT).data.boundedFormPayload,original);assert.deepEqual(body.boundedFormPayload,original);
    const count=f.calls.length;assert.equal((await page.submit(body)).status,'needs-verification');
    body.boundedFormPayload.inspector_name='Edited';page.invalidate();assert.equal((await page.submit(body)).status,'needs-verification');
    assert.equal(f.calls.length,count);page.close();assert.equal(f.observers.size,0);
  }
});

test('lost submit acknowledgement survives fresh recovery factory and read-only confirmation with no resend or browser receipt',async()=>{
  const f=fixture(),page=f.create();f.intercept(async(name,r)=>{if(name===SUBMIT)throw Error('PRIVATE lost acknowledgement');return r;});
  assert.equal((await page.submit(f.input())).status,'needs-verification');const rows=structuredClone([...f.h.f.docs]),count=f.calls.length;
  assert.equal((await page.submit(f.input())).status,'needs-verification');assert.equal(f.calls.length,count);page.close();
  const fresh=serverRecoveryClient(f.h);fresh.select(forms[0]);assert.equal(fresh.calls.length,0);
  const list=await fresh.api.list(),entry=await fresh.api.open(list.items[0].pendingId);
  assert.equal((await fresh.api.confirm(entry.request)).status,'confirmed');assert.equal(fresh.calls.includes(SUBMIT),false);
  assert.deepEqual([...f.h.f.docs],rows);fresh.close();
});

test('server access revoked after save or final readback denies submission and preserves explicit recovery without resend',async()=>{
  for(const phase of ['saved','pre-dispatch'])for(const change of ['disabled','membership','identity']){
    const f=fixture(),page=f.create();let reads=0,revoked=false,savedRows;
    const auth=f.h.f.auth,project=f.h.f.docs.get('projects/project-1'),employee=f.h.f.docs.get('employees/employee-1');
    const before={disabled:auth.disabled,members:[...project.memberUids],identityVersion:employee.identityVersion};
    f.intercept(async(name,result)=>{
      if(name==='getLinkedFieldPendingV1')reads++;
      if(!revoked&&((phase==='saved'&&name===PREP)||(phase==='pre-dispatch'&&name==='getLinkedFieldPendingV1'&&reads===3))){
        savedRows=structuredClone(f.h.rows());revoked=true;
        if(change==='disabled')auth.disabled=true;
        if(change==='membership')project.memberUids=project.memberUids.filter(id=>id!=='auth-1');
        if(change==='identity')employee.identityVersion++;
      }
      return result;
    });
    const input=f.input();assert.equal((await page.submit(input)).status,'needs-verification');assert.equal(revoked,true);
    assert.equal(f.calls.filter(call=>call.name===SUBMIT).length,phase==='saved'?0:1);
    assert.equal(f.h.f.targetRows().length,0);assert.deepEqual(f.h.rows(),savedRows);
    const calls=f.calls.length;assert.equal((await page.submit(input)).status,'needs-verification');assert.equal(f.calls.length,calls);
    page.close();assert.equal(f.observers.size,0);
    auth.disabled=before.disabled;project.memberUids=before.members;employee.identityVersion=before.identityVersion;
    const fresh=serverRecoveryClient(f.h);fresh.select(forms[0]);assert.equal(fresh.calls.length,0);
    const saved=await fresh.api.open((await fresh.api.list()).items[0].pendingId);
    assert.equal((await fresh.api.confirm(saved.request)).status,'needs-verification');
    assert.equal(fresh.calls.includes(SUBMIT),false);assert.equal(f.h.f.targetRows().length,0);
    assert.deepEqual(f.h.rows(),savedRows);fresh.close();assert.equal(fresh.observers.size,0);
  }
});

test('lost preparation acknowledgement preserves exact server pair without submitting or retrying',async()=>{
  const f=fixture(),page=f.create();f.intercept(async(name,r)=>{if(name===PREP)throw Error('PRIVATE preparation ack');return r;});
  assert.equal((await page.submit(f.input())).status,'needs-verification');assert.equal(f.h.rows().length,2);assert.equal(f.h.f.targetRows().length,0);
  const count=f.calls.length;assert.equal((await page.submit(f.input())).status,'needs-verification');assert.equal(f.calls.length,count);
  assert.equal(f.calls.some(c=>c.name===SUBMIT),false);page.close();
});

test('Auth A-B-A, form/project change, activation and close during saved preparation prevent obsolete submit',async()=>{
  for(const transition of ['auth','form','project','activation','close']){
    const f=fixture(),page=f.create(),entered=Promise.withResolvers(),release=Promise.withResolvers();
    f.intercept(async(name,r)=>{if(name===PREP){entered.resolve();await release.promise;}return r;});
    const pending=page.submit(f.input());await entered.promise;
    if(transition==='auth'){f.h.addPeer();f.emit({uid:'auth-2'});f.emit({uid:'auth-1'});}
    if(transition==='form'){page.invalidate();f.select({...f.selection(),form:{nodeType:1}});}
    if(transition==='project'){page.invalidate();f.select({...f.selection(),projectId:'project-2'});}
    if(transition==='activation'){f.mode('disabled');page.activationChanged();}
    if(transition==='close')page.close();
    release.resolve();assert.equal((await pending).status,'ignored');assert.equal(f.calls.some(c=>c.name===SUBMIT),false);
    assert.equal(f.h.rows().length,2);assert.equal(f.h.f.targetRows().length,0);page.close();
  }
});

test('live UID drift, ID-provider and selection callback reentry deny before dispatch with fixed results',async()=>{
  for(const kind of ['uid','id','selection']){
    const f=fixture(),page=f.create();
    if(kind==='uid')f.auth.currentUser={uid:'auth-2'};
    if(kind==='id')f.idHook(()=>page.invalidate());
    if(kind==='selection'){let once=false;f.readHook(()=>{if(!once){once=true;page.invalidate();}});}
    const result=await page.submit(f.input());assert.ok(['denied','ignored'].includes(result.status));assert.equal(f.calls.length,0);page.close();
  }
});

test('unsupported forms and malformed payloads are not coerced or promoted to a request',async()=>{
  for(const type of ['incident-report','daily-report','unknown'])assert.equal(isLinkedInspection(type,type),false);
  assert.equal(isLinkedInspection(forms[0],forms[1]),false);
  for(const bad of [{choices:['Yes','No']},{answer:true},{answer:3}]){
    const f=fixture(),page=f.create(),input=f.input();input.boundedFormPayload=bad;
    assert.equal((await page.submit(input)).status,'denied');assert.equal(f.calls.length,0);assert.deepEqual(input.boundedFormPayload,bad);page.close();
  }
});

test('concurrent clicks share one generation guard and setup failure closes already created observers',async()=>{
  const f=fixture(),page=f.create(),entered=Promise.withResolvers(),release=Promise.withResolvers();
  f.intercept(async(name,r)=>{if(name===PREP){entered.resolve();await release.promise;}return r;});
  const pending=page.submit(f.input());await entered.promise;assert.equal((await page.submit(f.input())).status,'busy');
  release.resolve();assert.equal((await pending).status,'acknowledged');assert.equal(f.calls.filter(c=>c.name===SUBMIT).length,1);page.close();
  const g=fixture(),observe=g.options.onAuthStateChanged;let registrations=0;
  g.options.onAuthStateChanged=(...args)=>{if(++registrations===3)throw Error('PRIVATE observer');return observe(...args);};
  assert.throws(g.create,/^Error: FIELD_INSPECTION_SUBMISSION_UNAVAILABLE$/);assert.equal(g.observers.size,0);assert.equal(g.calls.length,0);
});

test('same-UID notifications and A-B-A do not clear used-form retry prevention or retain a private payload cache',async()=>{
  const f=fixture(),page=f.create();assert.equal((await page.submit(f.input())).status,'acknowledged');const count=f.calls.length;
  f.h.addPeer();
  for(const user of [{uid:'auth-1'},{uid:'auth-2'},{uid:'auth-1'}]){
    f.emit(user);assert.equal((await page.submit(f.input())).status,'needs-verification');assert.equal(f.calls.length,count);
  }
  page.close();
});

test('actual inline Submit plus adapter commits once, loses acknowledgement, then fresh recovery confirms without legacy writes',async()=>{
  const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
  const source=html.slice(html.indexOf('    async function submitActiveDocumentToProject()'),html.indexOf('    function escapeHtml(',html.indexOf('    async function submitActiveDocumentToProject()')));
  const f=fixture(),page=f.create(),input=f.input(),messages=[],button={disabled:false,matches:()=>true};
  f.intercept(async(name,r)=>{if(name===SUBMIT)throw Error('PRIVATE lost acknowledgement');return r;});
  const values={palDocumentSubmissionInFlight:false,document:{activeElement:button},
    getActiveDocumentForm:()=>({active:f.selection().form,form:{dataset:{saveKey:input.formType}},data:input.boundedFormPayload}),
    PAL_LINKED_INSPECTION_SUBMISSION_MODE:'enabled',isLinkedInspection,
    palLinkedInspectionSubmission:page,URLSearchParams,window:{location:{search:''},toastPalMessage:text=>messages.push(text)}};
  // Same realm as modules (unlike a separate VM realm), no HTML/SDK initialization.
  f.selection().form.id=input.formType;
  const submit=new Function(...Object.keys(values),source+';return submitActiveDocumentToProject;')(...Object.values(values));
  await submit();assert.equal(button.disabled,false);assert.match(messages.at(-1),/not confirmed/);
  const count=f.calls.length;await submit();assert.equal(f.calls.length,count);assert.equal(f.calls.filter(c=>c.name===SUBMIT).length,1);
  assert.equal(f.h.rows().length,2);assert.equal(f.h.f.targetRows().length,3);page.close();
  const fresh=serverRecoveryClient(f.h);fresh.select(forms[0]);const list=await fresh.api.list(),saved=await fresh.api.open(list.items[0].pendingId);
  assert.equal((await fresh.api.confirm(saved.request)).status,'confirmed');assert.equal(fresh.calls.includes(SUBMIT),false);fresh.close();
  assert.doesNotMatch(JSON.stringify(messages),/PRIVATE|Saved on this device|acknowledged/);
});

test('inline module parses without initialization; new secure hook stays disabled and does not broaden the form catalog',()=>{
  const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
  const blocks=[...html.matchAll(/<script type="module">([\s\S]*?)<\/script>/g)];assert.ok(blocks.length);
  for(const block of blocks)execFileSync(process.execPath,['--check','--input-type=module'],{input:block[1],timeout:5000,stdio:['pipe','pipe','pipe']});
  assert.match(html,/if \(PAL_LINKED_INSPECTION_SUBMISSION_MODE === 'enabled'\)/);
  assert.match(html,/import \{ app, auth, db, submitEmployeeFieldFormCallable \} from "\.\/assets\/js\/config\/pal-firebase\.js"/);
  assert.doesNotMatch(html,/initializeApp\(|const firebaseConfig\s*=/); // No second default app or hard-coded environment fallback.
  assert.match(html,/window\.invalidatePalLinkedInspection\?\.\(\)/);
  const source=fs.readFileSync(new URL('../assets/js/linked-field-inspection-submission-page.js',import.meta.url),'utf8');
  assert.doesNotMatch(source,/localStorage|sessionStorage|fetch\(|addDoc|deleteDoc|setDoc/);
});
