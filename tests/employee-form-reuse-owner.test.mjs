// Exact saved page helpers with synthetic DOM/Auth/storage only. No SDK/browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE} from '../assets/js/field-workflow-delivery-policy.js';
const home=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const projects=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const key='harness-checklist';
function definition(name){
  let marker='    function '+name+'(',start=home.indexOf(marker);
  if(start<0){marker='    async function '+name+'(';start=home.indexOf(marker);}assert.ok(start>=0);
  const tail=home.slice(start+marker.length),next=/\n    (?:async )?function /.exec(tail);assert.ok(next);
  return home.slice(start,start+marker.length+next.index);
}
function fixture(){
  let actor=null,reads=0,deletes=0,readerHook=null,storageHook=null,domHook=null;
  const messages=[],data={inspector_name:'Synthetic A original'},record={version:'pal-owner-copy-v1',actorUid:'A',formKey:key,documentData:data};
  let stored=JSON.stringify(record),display='';
  const field={name:'inspector_name',type:'text',value:''},box={style:{}};
  const page={id:key,style:{setProperty:(_k,v)=>{display=v;},removeProperty:()=>{display='';}},
    querySelectorAll:()=>[field],querySelector:s=>s==='.toolbar'?{parentNode:{insertBefore(){domHook?.('insert');}}}:null};
  const window={location:{search:'?palProjectForm=1&employeeCenter=1&reuse=1&form='+key},
    readPalReuseActor:()=>{readerHook?.();return actor;},toastPalMessage:v=>messages.push(v)};
  const context=vm.createContext({fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,PAL_FIELD_WORKFLOW_DELIVERY_MODE,URLSearchParams,window,
    sessionStorage:{getItem:()=>{reads++;storageHook?.();return stored;},removeItem:()=>deletes++},
    document:{querySelector:()=>page,getElementById:id=>id==='pal-reuse-review-confirm'?{checked:true}:page,
      createElement:()=>{domHook?.('create');return box;}}});
  for(const name of ['employeeFormReuseSession','readEmployeeFormReuseActor','holdEmployeeFormReuseView','employeeFormReuseFresh',
    'handleEmployeeFormReuseAuthChange','captureEmployeeFormReusePageAccess','registerEmployeeFormReusePreview',
    'captureEmployeeFormReuseSubmission','applyEmployeeFormReuse'])vm.runInContext(definition(name),context);
  return {c:context,page,field,messages,window,record,box,
    apply:()=>context.applyEmployeeFormReuse(key),emit:value=>{actor=value;context.handleEmployeeFormReuseAuthChange();},
    live:value=>{actor=value;},stored:()=>stored,setStored:v=>{stored=JSON.stringify(v);},
    readerHook:fn=>readerHook=fn,storageHook:fn=>storageHook=fn,domHook:fn=>domHook=fn,
    reads:()=>reads,deletes:()=>deletes,display:()=>display};
}
test('copy waits for observed owner before reading storage or filling; same-owner first Auth event reveals it',()=>{
  const f=fixture();f.apply();assert.equal(f.reads(),0);assert.equal(f.field.value,'');assert.equal(f.page.hidden,true);
  f.emit('A');assert.equal(f.field.value,'Synthetic A original');assert.equal(f.page.hidden,false);assert.equal(f.page.inert,false);
  assert.equal(f.c.captureEmployeeFormReuseSubmission()(),true);assert.equal(f.deletes(),0);
});
test('old ownerless, wrong-owner, wrong-version and malformed copies stay held without deletion or private messages',()=>{
  for(const mutate of [r=>{delete r.actorUid;},r=>{r.actorUid='B';},r=>{delete r.version;},r=>{r.formKey='incident-report';},r=>{r.documentData=[];}]){
    const f=fixture(),record=structuredClone(f.record);mutate(record);f.setStored(record);const before=f.stored();
    f.emit('A');assert.equal(f.field.value,'');assert.equal(f.page.hidden,true);assert.equal(f.page.inert,true);
    assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);assert.equal(f.stored(),before);assert.equal(f.deletes(),0);
    assert.match(f.messages[0],/reselect/);assert.doesNotMatch(f.messages.join(' '),/Synthetic A original/);
  }
});
test('signout or same-UID notification permanently retires copied view, preserving edits and stored source through A-B-A',()=>{
  for(const next of [null,'A','B']){
    const f=fixture();f.emit('A');const old=f.c.captureEmployeeFormReuseSubmission();f.field.value='Unfinished synthetic edit';const before=f.stored();
    f.emit(next);assert.equal(f.page.hidden,true);assert.equal(f.page.inert,true);assert.equal(f.display(),'none');assert.equal(old(),false);
    f.emit('B');f.emit('A');f.apply();assert.equal(f.page.hidden,true);assert.equal(f.field.value,'Unfinished synthetic edit');
    assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);assert.equal(f.stored(),before);assert.equal(f.deletes(),0);
  }
});
test('storage and DOM callback Auth reentry cannot reveal obsolete copied data or grant a usable submission guard',()=>{
  for(const boundary of ['storage','create','insert']){
    const f=fixture();let once=false;
    const change=()=>{if(!once){once=true;f.emit('B');}};
    if(boundary==='storage')f.storageHook(change);else f.domHook(stage=>{if(stage===boundary)change();});
    f.emit('A');assert.equal(f.page.hidden,true);assert.equal(f.display(),'none');
    assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);assert.equal(f.deletes(),0);
  }
});
test('live UID drift without observer denies submission and hides copied view; provider errors remain fixed',()=>{
  const f=fixture();f.emit('A');const guard=f.c.captureEmployeeFormReuseSubmission();f.live('B');
  assert.equal(guard(),false);assert.equal(f.page.hidden,true);assert.equal(f.page.inert,true);
  const g=fixture();g.readerHook(()=>{throw Error('PRIVATE provider');});g.apply();
  assert.equal(g.field.value,'');assert.equal(g.page.hidden,true);assert.equal(g.reads(),0);assert.doesNotMatch(g.messages.join(' '),/PRIVATE/);
});
test('copied submission guard is tied to original active page and exact form identity, including delayed replies after navigation',()=>{
  for(const change of ['active','identity']){
    const f=fixture();f.emit('A');const guard=f.c.captureEmployeeFormReuseSubmission();assert.equal(guard(f.page,key),true);
    if(change==='active')f.c.document.querySelector=()=>({id:key});
    assert.equal(guard(change==='identity'?{id:key}:f.page,key),false);assert.equal(f.page.hidden,true);
    assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);assert.equal(f.deletes(),0);
  }
});
test('actual inline Submit rejects held copy before field collection, drafts, provider dispatch or stale success notices',async()=>{
  for(const phase of ['before','collect','reply']){
    const f=fixture();f.emit('A');let collections=0,drafts=0,dispatches=0,timers=0;
    const button={disabled:false,matches:()=>true};f.c.document.activeElement=button;
    const ready=Promise.withResolvers(),release=Promise.withResolvers();
    Object.assign(f.c,{palDocumentSubmissionInFlight:false,PAL_LINKED_INSPECTION_SUBMISSION_MODE:'enabled',isLinkedInspection:()=>true,
      getActiveDocumentForm:()=>{collections++;if(phase==='collect')f.emit('B');return {active:f.page,form:{dataset:{saveKey:key}},data:{inspector_name:f.field.value}};},
      palLinkedInspectionSubmission:{submit:async()=>{dispatches++;ready.resolve();await release.promise;return {status:'acknowledged'};}}});
    f.window.savePalFormLocally=()=>drafts++;f.window.setTimeout=()=>timers++;
    const start=home.indexOf('    async function submitActiveDocumentToProject()'),end=home.indexOf('    function escapeHtml(',start);
    vm.runInContext(home.slice(start,end),f.c);
    if(phase==='before')f.emit('B');const pending=f.c.submitActiveDocumentToProject();
    if(phase==='reply'){await ready.promise;f.emit('B');release.resolve();}
    await pending;assert.equal(dispatches,phase==='reply'?1:0);assert.equal(collections,phase==='before'?0:1);
    assert.equal(drafts,0);assert.equal(timers,0);assert.equal(button.disabled,false);
    assert.equal(f.deletes(),0);assert.doesNotMatch(f.messages.join(' '),/acknowledged/);
  }
});
test('actual sender captures current owner, preserves source and refuses storage or Auth-reentrant navigation',()=>{
  for(const boundary of ['none','serialize','storage','failure']){
    const row={id:'record-1',formKey:key,documentData:{inspector_name:'Synthetic A'}},cached={history:[row]},auth={currentUser:{uid:'A'}},writes=[],messages=[],window={};
    const context=vm.createContext({window,auth,currentUser:{uid:'A'},currentEmployeeCenterData:()=>auth.currentUser?.uid==='A'?cached:null,
      canUseLegacyFieldForm:()=>true,employeeCenterForms:[[key]],toast:v=>messages.push(v),location:{href:''},encodeURIComponent,
      sessionStorage:{setItem:(_key,value)=>{if(boundary==='failure')throw Error('PRIVATE storage');writes.push(value);if(boundary==='storage')auth.currentUser={uid:'B'};}}});
    if(boundary==='serialize')row.documentData.toJSON=()=>{auth.currentUser={uid:'B'};return {inspector_name:'Synthetic A'};};
    const start=projects.indexOf('  window.startEmployeeFormReuse = function('),end=projects.indexOf('  async function loadUserProfile(',start);
    vm.runInContext(projects.slice(start,end),context);window.startEmployeeFormReuse('record-1');
    if(boundary==='none'){
      assert.equal(JSON.parse(writes[0]).actorUid,'A');assert.equal(JSON.parse(writes[0]).version,'pal-owner-copy-v1');assert.match(context.location.href,/reuse=1/);
      const receiver=fixture();receiver.setStored(JSON.parse(writes[0]));receiver.emit('A');
      assert.equal(receiver.field.value,'Synthetic A');assert.equal(receiver.page.hidden,false);
      assert.equal(receiver.c.captureEmployeeFormReuseSubmission()(),true);
    }
    else {assert.equal(context.location.href,'');assert.match(messages[0],/reselect/);assert.doesNotMatch(messages.join(' '),/PRIVATE/);}
    assert.equal(row.documentData.inspector_name,'Synthetic A');
  }
});
test('legacy copied submission retains handoff and suppresses stale success, errors and delayed navigation',async()=>{
  for(const phase of ['success','reply','reject','timer']){
    const f=fixture();f.emit('A');const release=Promise.withResolvers(),ready=Promise.withResolvers(),timers=[];
    const before=f.stored(),button={disabled:false,matches:()=>true};f.c.document.activeElement=button;
    f.window.savePalFormLocally=()=>true;f.window.setTimeout=fn=>timers.push(fn);
    Object.assign(f.c,{palDocumentSubmissionInFlight:false,PAL_LINKED_INSPECTION_SUBMISSION_MODE:'disabled',palCurrentUser:{uid:'A'},
      canUseLegacyFieldForm:()=>true,getDocumentProjectHints:()=>({projectName:'Synthetic project'}),
      getActiveDocumentForm:()=>({active:f.page,form:{dataset:{saveKey:key}},data:{inspector_name:f.field.value}}),
      submitEmployeeFieldFormCallable:async()=>{ready.resolve();await release.promise;if(phase==='reject')throw Error('PRIVATE transport');return {data:{projectName:'Synthetic project'}};},
      console:{error:()=>assert.fail('stale failure must not reach logging')}});
    const start=home.indexOf('    async function submitActiveDocumentToProject()'),end=home.indexOf('    function escapeHtml(',start);
    vm.runInContext(home.slice(start,end),f.c);const pending=f.c.submitActiveDocumentToProject();await ready.promise;
    if(['reply','reject'].includes(phase))f.emit('B');release.resolve();await pending;
    if(['reply','reject'].includes(phase)){assert.equal(timers.length,0);assert.doesNotMatch(f.messages.join(' '),/Submitted to|PRIVATE|submission did not/);}
    else {assert.equal(timers.length,1);if(phase==='timer')f.emit('B');timers[0]();assert.equal(!!f.window.location.href,phase==='success');}
    assert.equal(f.stored(),before);assert.equal(f.deletes(),0);assert.equal(button.disabled,false);
  }
});
test('actual Auth handler invokes retirement before awaits, isolates view errors and keeps secure gates disabled',async()=>{
  const start=home.indexOf('    async function handlePalFormAuthChange('),end=home.indexOf('    async function loadUserProfile(',start),body=home.slice(start,end);
  assert.ok(body.indexOf('window.handlePalFormReuseAuthChange?.()')<body.indexOf('await loadUserProfile(user)'));
  assert.ok(body.indexOf('window.handlePalDraftAuthChange?.()')<body.indexOf('window.handlePalFormReuseAuthChange?.()'));
  assert.match(home,/window\.readPalReuseActor = \(\) => palCurrentUser\?\.uid && palCurrentUser.uid === auth.currentUser\?\.uid/);
  for(const throws of [false,true]){
    const order=[],auth={currentUser:{uid:'A'}},c=vm.createContext({auth,window:{
      handlePalDraftAuthChange:()=>{order.push('draft');if(throws)throw Error('PRIVATE draft');},
      handlePalFormReuseAuthChange:()=>{order.push('view');if(throws)throw Error('PRIVATE view');}},
      clearDailyReportProjectChoice:()=>order.push('selector'),loadUserProfile:async()=>{order.push('profile');return {};},refreshDailyReportProjects:async()=>order.push('refresh')});
    vm.runInContext('let palFormAuthEpoch=0,palProjectRefreshEpoch=0,palCurrentUser=null,palCurrentUserProfile=null;'+body,c);
    await c.handlePalFormAuthChange(auth.currentUser);assert.deepEqual(order,['draft','view','selector','profile','refresh']);
  }
  for(const file of ['linked-field-inspection-submission-page.js','linked-field-history-page.js'])
    assert.match(fs.readFileSync(new URL('../assets/js/'+file,import.meta.url),'utf8'),/export const PAL_[A-Z_]+MODE\s*=\s*'disabled'/);
});

test('held copied form cannot be serialized through shared draft or named-field helpers after account switch',()=>{
  const f=fixture();f.emit('A');const form={closest:()=>f.page,dataset:{saveKey:key}};
  for(const name of ['inspectionDraftScope','collectNamedDocumentFields','formToJSON','getActiveDocumentForm'])vm.runInContext(definition(name),f.c);
  assert.equal(f.c.formToJSON(form).inspector_name,'Synthetic A original');
  assert.equal(f.c.getActiveDocumentForm().data.inspector_name,'Synthetic A original');
  f.emit('B');assert.equal(f.field.value,'Synthetic A original'); // Held edits are not deleted.
  assert.equal(JSON.stringify(f.c.formToJSON(form)),'{}');
  assert.equal(JSON.stringify(f.c.collectNamedDocumentFields(f.page)),'{}');
  assert.equal(f.c.getActiveDocumentForm().active,null);
  f.window.location.search=''; // Removing route hints cannot turn held data into an ordinary form.
  assert.equal(JSON.stringify(f.c.formToJSON(form)),'{}');assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);
  const g=fixture();g.emit('A');for(const name of ['inspectionDraftScope','collectNamedDocumentFields','formToJSON'])vm.runInContext(definition(name),g.c);
  Object.defineProperty(g.field,'value',{get(){g.emit('B');g.emit('A');return 'Synthetic obsolete value';}});
  assert.equal(JSON.stringify(g.c.collectNamedDocumentFields(g.page)),'{}');assert.equal(g.page.hidden,true);
});

function exportFixture({ordinary=false}={}){
  const f=fixture();if(ordinary)f.window.location.search='';else f.emit('A');
  const calls={clones:0,copies:0,opens:0,writes:0,prints:0,fallbackPrints:0,shares:0,blobs:0,clicks:0,labels:0,closes:0,saves:0},timers=[];
  const form={closest:()=>f.page,dataset:{saveKey:key}};let clonedValue='';
  const cloneField={setAttribute:(_k,value)=>{calls.copies++;clonedValue=value;}};
  const clone={style:{},classList:{add(){}},querySelectorAll:s=>s==='input, textarea, select'?[cloneField]:[],
    get outerHTML(){return '<section>'+clonedValue+'</section>';}};
  f.page.cloneNode=()=>{calls.clones++;return clone;};f.page.querySelector=s=>s==='form[data-save-key]'?form:null;
  f.page.querySelectorAll=s=>s==='canvas'?[]:[f.field];
  f.c.document.title='Original title';f.c.document.querySelectorAll=()=>[];f.c.document.body={appendChild(){}};
  f.c.document.createElement=()=>({style:{},click:()=>calls.clicks++,remove(){}});
  f.window.open=()=>{calls.opens++;return {document:{open(){},write:()=>calls.writes++,close(){}},close:()=>calls.closes++,focus(){},print:()=>calls.prints++};};
  f.window.print=()=>calls.fallbackPrints++;f.window.setTimeout=fn=>timers.push(fn);
  Object.assign(f.c,{setTimeout:fn=>timers.push(fn),getCleanDocumentTitle:()=> 'Synthetic-inspection',palSavedMessage:()=>calls.labels++,
    toastPalMessage:()=>calls.labels++,palNotice:()=>calls.labels++,
    savePalFormLocally:()=>calls.saves++,navigator:{share:async()=>{calls.shares++;}},
    Blob:class{constructor(){calls.blobs++;}},URL:{createObjectURL:()=> 'blob:synthetic',revokeObjectURL(){}}});
  for(const name of ['isOwnerBoundInspectionKey','inspectionDraftScope','collectNamedDocumentFields','formToJSON','saveForm','copyLiveValuesIntoClone','getCleanPrintableHTML',
    'openCleanPrintWindow','printPage','exportCurrentPagePDF','shareCurrentPage','saveCurrentPageToFiles'])vm.runInContext(definition(name),f.c);
  return {...f,calls,timers,clone,form};
}
test('held copy blocks shared print, PDF, share, download, cloning and manual-save side effects while retaining fields',async()=>{
  const f=exportFixture();assert.match(f.c.getCleanPrintableHTML(),/Synthetic A original/);const before={...f.calls};
  f.emit('B');assert.equal(f.c.getCleanPrintableHTML(),'');assert.equal(f.c.copyLiveValuesIntoClone(f.page,f.clone),false);
  assert.equal(f.c.openCleanPrintWindow(true),false);f.c.printPage();await f.c.exportCurrentPagePDF();
  await f.c.shareCurrentPage();await f.c.saveCurrentPageToFiles();f.c.saveForm(key);
  assert.deepEqual(f.calls,before);assert.equal(f.field.value,'Synthetic A original');assert.equal(f.deletes(),0);
  const reentrant=exportFixture(),clone=reentrant.page.cloneNode;
  reentrant.page.cloneNode=()=>{const result=clone();reentrant.emit('B');return result;};
  assert.equal(reentrant.c.getCleanPrintableHTML(),'');assert.equal(reentrant.calls.opens,0);
});
test('owned preview retires on Auth transition and delayed printing/title restoration cannot affect the next account',()=>{
  const f=exportFixture();assert.equal(f.c.openCleanPrintWindow(true),true);assert.equal(f.calls.opens,1);assert.equal(f.calls.writes,1);
  f.emit('B');assert.equal(f.calls.closes,1);f.c.document.title='Next account title';
  for(const timer of f.timers)timer();assert.equal(f.calls.prints,0);assert.equal(f.calls.fallbackPrints,0);
  assert.equal(f.c.document.title,'Next account title');assert.equal(f.deletes(),0);
});
test('preview retirement closes every owned view once despite failing or Auth-reentrant close callbacks',()=>{
  for(const behavior of ['throw','reenter']){
    const f=exportFixture();let first=0,second=0;
    const a={close(){first++;if(behavior==='throw')throw Error('PRIVATE close');f.c.handleEmployeeFormReuseAuthChange();}},b={close(){second++;}};
    assert.equal(f.c.registerEmployeeFormReusePreview(f.page,a),true);assert.equal(f.c.registerEmployeeFormReusePreview(f.page,b),true);
    f.emit('B');assert.equal(first,1);assert.equal(second,1);assert.equal(f.page.hidden,true);
    assert.equal(f.c.captureEmployeeFormReuseSubmission()(),false);assert.doesNotMatch(f.messages.join(' '),/PRIVATE/);
  }
});
test('ordinary noncopy forms retain synthetic print, share, download and local save without a new Auth requirement',async()=>{
  const f=exportFixture({ordinary:true});f.field.value='Ordinary offline edit';
  assert.match(f.c.getCleanPrintableHTML(),/Ordinary offline edit/);assert.equal(f.c.openCleanPrintWindow(),true);
  await f.c.shareCurrentPage();await f.c.saveCurrentPageToFiles();f.c.saveForm(key);
  assert.equal(f.calls.opens,1);assert.equal(f.calls.shares,1);assert.equal(f.calls.blobs,1);assert.equal(f.calls.clicks,1);assert.equal(f.calls.saves,1);
});
test('both installed footer implementations block held autosave and preserve ordinary preview share and save behavior',async()=>{
  const starts=[...home.matchAll(/  function saveActiveFormSilently\(\)\{/g)].map(m=>m.index);assert.equal(starts.length,2);
  for(const start of starts)for(const ordinary of [false,true]){
    const f=exportFixture({ordinary}),end=home.indexOf('  window.standardizePalFormFooters',start);assert.ok(end>start);
    vm.runInContext(home.slice(start,end),f.c);if(!ordinary)f.emit('B');
    f.window.palPreviewDocument();f.window.palSavePdfDocument();await f.window.palShareDocument();
    assert.equal(f.calls.saves,ordinary?3:0);assert.equal(f.calls.opens,ordinary?2:0);assert.equal(f.calls.shares,ordinary?1:0);
    assert.equal(f.calls.fallbackPrints,0);assert.equal(f.deletes(),0);
  }
});

test('actual draft guard composes with both footers and export helpers without bypassing held edits or owned preview retirement',async()=>{
  const starts=[...home.matchAll(/  function saveActiveFormSilently\(\)\{/g)].map(m=>m.index);
  for(const start of starts){
    const f=exportFixture({ordinary:true});f.emit('A');
    vm.runInContext(['isOwnerBoundInspectionKey','inspectionDraftSession','captureInspectionDraftPageAccess',
      'handleInspectionDraftAuthChange','restoreInspectionDrafts'].map(definition).join('\n'),f.c);
    f.c.handleInspectionDraftAuthChange();f.field.value='Owned unfinished inspection';
    assert.equal(f.c.openCleanPrintWindow(true),true);
    const end=home.indexOf('  window.standardizePalFormFooters',start);vm.runInContext(home.slice(start,end),f.c);
    f.emit('B');f.c.handleInspectionDraftAuthChange();const before={...f.calls};
    f.window.palPreviewDocument();f.window.palSavePdfDocument();await f.window.palShareDocument();
    await f.c.shareCurrentPage();await f.c.saveCurrentPageToFiles();f.c.saveForm(key);
    for(const timer of f.timers)timer();
    assert.deepEqual(f.calls,before);assert.equal(f.calls.closes,1);assert.equal(f.page.hidden,true);
    assert.equal(f.field.value,'Owned unfinished inspection');assert.equal(f.deletes(),0);
  }
});
