import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createSensitivePayrollReview,createSensitivePayrollReviewSdkPort,createSensitivePayrollReviewDomView} from '../assets/js/security/sensitive-payroll-review.js';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
import {isSensitiveOrdinaryRecord} from '../assets/js/security/sensitive-ordinary-boundary.js';
const input={purpose:'Synthetic payroll processing',correlationId:'payroll-correlation-1'};
const selection={payrollId:'payroll-1',projectId:'project-1'};
function browserFixture(readPayroll){
  const auth={currentUser:{uid:'reviewer-1'}},shown=[],statuses=[];let observer,errors,calls=0,mode='enabled',clears=0,closed=0,activationHook=null;
  const view={clear:()=>{clears++;shown.length=0;return true;},render:record=>{shown.push(record);return true;},setStatus:s=>statuses.push(s)};
  const workspace=createSensitivePayrollReview({auth,onIdTokenChanged:(a,next,error)=>{assert.equal(a,auth);observer=next;errors=error;next(auth.currentUser);return()=>closed++;},
    readPayroll:data=>{calls++;return readPayroll(data);},view,readActivationMode:()=>{if(activationHook)activationHook();return mode;}});
  return {auth,view,workspace,shown,statuses,change:uid=>{auth.currentUser=uid===null?null:{uid};observer(auth.currentUser);},error:()=>errors(),calls:()=>calls,clears:()=>clears,closed:()=>closed,setMode:m=>mode=m,onActivation:fn=>activationHook=fn};
}
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const response=()=>({status:'payroll-review-ready',record:{id:'payroll-1',projectId:'project-1',workDate:'2026-10-31',documentData:{rows:[{workerName:'Synthetic',ssnLast4:'0000',totalHours:'8.00'}]}}});

test('ordinary clearing and malformed selections require explicit review but preserve observed identity',async()=>{
  const b=browserFixture(async()=>response());
  for(const malformed of [null,{}, {...selection,payrollId:''},{...selection,projectId:42},{...selection,payrollId:'bad\n'}]){
    assert.equal(b.workspace.selectPayroll(selection),true);assert.deepEqual(await b.workspace.open(input),{status:'ready'});
    const before=b.calls();assert.equal(b.workspace.selectPayroll(malformed),false);assert.equal(b.shown.length,0);
    assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});assert.equal(b.calls(),before);
    assert.equal(b.workspace.clearSelection(),true);assert.equal(b.workspace.selectPayroll(selection),true);
  }
  assert.equal(b.workspace.clearSelection(),true);assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});
  assert.equal(b.workspace.selectPayroll(selection),true);assert.deepEqual(await b.workspace.open(input),{status:'ready'});b.workspace.close();
});

test('selection clearing cannot resurrect identity after full invalidation drift disabled mode or failed clearing',async()=>{
  for(const reason of ['invalidate','signout','error','drift','disabled','close','clear-false','clear-throw','status-throw']){
    const b=browserFixture(async()=>response());const clear=b.view.clear,status=b.view.setStatus;
    if(reason==='invalidate')b.workspace.invalidate();if(reason==='signout')b.change(null);if(reason==='error')b.error();
    if(reason==='drift')b.auth.currentUser={uid:'other'};if(reason==='disabled')b.setMode('disabled');if(reason==='close')b.workspace.close();
    if(reason==='clear-false')b.view.clear=()=>false;if(reason==='clear-throw')b.view.clear=()=>{throw Error('private');};if(reason==='status-throw')b.view.setStatus=()=>{throw Error('private');};
    assert.equal(b.workspace.clearSelection(),false,reason);
    b.view.clear=clear;b.view.setStatus=status;b.setMode('enabled');b.auth.currentUser={uid:'reviewer-1'};
    assert.equal(b.workspace.selectPayroll(selection),false,reason);assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});assert.equal(b.calls(),0);b.workspace.close();
  }
});

test('selection clearing reentry never restores its old identity over Auth or lifecycle transitions',async()=>{
  for(const phase of ['clear','status'])for(const transition of ['signout','error','ABA','invalidate','close']){
    const b=browserFixture(async()=>response());const key=phase==='clear'?'clear':'setStatus',original=b.view[key];let fired=false;
    b.view[key]=(...args)=>{const result=original(...args);if(!fired){fired=true;
      if(transition==='signout')b.change(null);if(transition==='error')b.error();
      if(transition==='ABA'){b.change('other');b.change('reviewer-1');}
      if(transition==='invalidate')b.workspace.invalidate();if(transition==='close')b.workspace.close();
    }return result;};
    assert.equal(b.workspace.clearSelection(),false);b.view[key]=original;
    // ABA may establish a fresh observed identity; the outer clear must not own it.
    assert.equal(b.workspace.selectPayroll(selection),transition==='ABA');assert.equal(b.calls(),0);b.workspace.close();
  }
});

test('clearing an old request fences late success and failure while preserving a newer explicit view',async()=>{
  for(const fail of [false,true]){
    const old=deferred();let reads=0;const b=browserFixture(()=>++reads===1?old.promise:response());
    b.workspace.selectPayroll(selection);const pending=b.workspace.open(input);assert.equal(b.workspace.clearSelection(),true);
    assert.equal(b.workspace.selectPayroll(selection),true);assert.deepEqual(await b.workspace.open(input),{status:'ready'});
    const shown=[...b.shown],statuses=[...b.statuses];fail?old.reject(Error('PRIVATE')):old.resolve(response());
    assert.deepEqual(await pending,{status:'unavailable'});assert.deepEqual(b.shown,shown);assert.deepEqual(b.statuses,statuses);b.workspace.close();
  }
});

test('selection clearing does not establish identity from currentUser before the observer fires',()=>{
  const auth={currentUser:{uid:'reviewer-1'}};let observe;
  const workspace=createSensitivePayrollReview({auth,onIdTokenChanged:(_,next)=>{observe=next;return()=>{};},readPayroll:()=>{throw Error('must not request');},readActivationMode:()=> 'enabled',view:{clear:()=>true,render:()=>true,setStatus(){}}});
  assert.equal(workspace.clearSelection(),false);assert.equal(workspace.selectPayroll(selection),false);
  observe(auth.currentUser);assert.equal(workspace.clearSelection(),true);assert.equal(workspace.selectPayroll(selection),true);workspace.close();
});

test('activation callback reentry and failure cannot preserve a stale observed identity',()=>{
  for(const transition of ['close','invalidate','signout','drift','throw','disabled']){
    const b=browserFixture(async()=>response());
    b.onActivation(()=>{b.onActivation(null);
      if(transition==='close')b.workspace.close();if(transition==='invalidate')b.workspace.invalidate();if(transition==='signout')b.change(null);
      if(transition==='drift')b.auth.currentUser={uid:'other'};if(transition==='throw')throw Error('PRIVATE activation');if(transition==='disabled')b.setMode('disabled');
    });
    assert.equal(b.workspace.clearSelection(),false,transition);b.auth.currentUser={uid:'reviewer-1'};b.setMode('enabled');
    assert.equal(b.workspace.selectPayroll(selection),false,transition);assert.equal(b.calls(),0);b.workspace.close();
  }
});

test('activation or UID loss after clearing but before selection drops the retained identity',()=>{
  for(const drift of ['activation','uid']){
    const b=browserFixture(async()=>response());let calls=0;
    b.onActivation(()=>{if(++calls===2){if(drift==='activation')b.setMode('disabled');else b.auth.currentUser={uid:'other'};}});
    assert.equal(b.workspace.selectPayroll(selection),false,drift);
    b.onActivation(null);b.setMode('enabled');b.auth.currentUser={uid:'reviewer-1'};
    assert.equal(b.workspace.selectPayroll(selection),false,drift);assert.equal(b.calls(),0);b.workspace.close();
  }
});

test('failed review recovery cannot retain identity across activation callback UID drift',async()=>{
  for(const failure of ['input','provider']){
    const b=browserFixture(async()=>{throw Error('PRIVATE provider failure');});
    assert.equal(b.workspace.selectPayroll(selection),true);
    const status=b.view.setStatus;let drifted=false;
    b.view.setStatus=value=>{status(value);if(value==='unavailable')b.onActivation(()=>{
      b.onActivation(null);drifted=true;b.auth.currentUser={uid:'other-reviewer'};
    });};
    assert.deepEqual(await b.workspace.open(failure==='input'?{...input,purpose:''}:input),{status:'unavailable'});
    assert.equal(drifted,true);assert.equal(b.shown.length,0);assert.equal(b.calls(),failure==='input'?0:1);
    b.view.setStatus=status;b.auth.currentUser={uid:'reviewer-1'};
    assert.equal(b.workspace.selectPayroll(selection),false,'silent UID restoration must not restore observed authority');
    b.change('reviewer-1');assert.equal(b.workspace.selectPayroll(selection),true);b.workspace.close();
  }
});

test('explicit review composes actual server authorization audit and memory-only client without automatic requests',async()=>{
  const f=payrollReviewFixture(),b=browserFixture(data=>f.make().readPayroll({auth:structuredClone(f.auth),data}));
  assert.equal(b.calls(),0);assert.equal(b.workspace.selectPayroll(selection),true);assert.equal(b.calls(),0);
  assert.deepEqual(await b.workspace.open(input),{status:'ready'});assert.equal(b.shown[0].documentData.rows[0].ssnLast4,'0000');assert.equal(f.audits().length,1);
  b.change(null);assert.equal(b.shown.length,0);assert.equal(b.calls(),1);b.workspace.close();assert.equal(b.closed(),1);
});

test('a failed clear after selection blocks the private request even when the view returns false without throwing',async()=>{
  const b=browserFixture(async()=>response());assert.equal(b.workspace.selectPayroll(selection),true);
  b.view.clear=()=>false;assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});assert.equal(b.calls(),0);b.workspace.close();
});

test('fixed Staging SDK port refuses wrong activation project and provider reentry before dispatch with no construction request',async()=>{
  for(const [mode,project]of [['disabled','pal-safety-hub-staging'],['enabled','pal-safety-hub']]){
    let touched=0;const call=createSensitivePayrollReviewSdkPort({app:{options:{projectId:project}},getFunctions:()=>touched++,httpsCallable:()=>touched++,readActivationMode:()=>mode});
    assert.equal(touched,0);await assert.rejects(call(selection));assert.equal(touched,0);
  }
  let mode='enabled',bound=0,requests=0;
  const call=createSensitivePayrollReviewSdkPort({app:{options:{projectId:'pal-safety-hub-staging'}},getFunctions:(app,region)=>{assert.equal(region,'us-central1');mode='disabled';return {};},
    httpsCallable:()=>{bound++;return()=>requests++;},readActivationMode:()=>mode});
  await assert.rejects(call(selection));assert.equal(bound,0);assert.equal(requests,0);
  const fixed=createSensitivePayrollReviewSdkPort({app:{options:{projectId:'pal-safety-hub-staging'}},getFunctions:()=>({}),httpsCallable:(f,name)=>{
    assert.equal(name,'getSensitivePayrollReviewV1');return async data=>({data});},readActivationMode:()=> 'enabled'});
  assert.deepEqual(await fixed(selection),selection);
});

test('A to logout B to A invalidates old success and failure without automatic replay',async()=>{
  for(const fail of [false,true]){
    const pending=deferred(),b=browserFixture(()=>pending.promise);b.workspace.selectPayroll(selection);const old=b.workspace.open(input);
    b.change(null);b.change('reviewer-2');b.change('reviewer-1');assert.equal(b.shown.length,0);assert.equal(b.calls(),1);
    fail?pending.reject(Error('private provider token')):pending.resolve(response());
    assert.deepEqual(await old,{status:'unavailable'});assert.equal(b.shown.length,0);assert.equal(b.calls(),1);
  }
});

test('an obsolete request cannot clear newer content or overwrite its status',async()=>{
  for(const fail of [false,true]){
    const first=deferred();let count=0;const b=browserFixture(()=>++count===1?first.promise:Promise.resolve(response()));
    b.workspace.selectPayroll(selection);const old=b.workspace.open(input);assert.deepEqual(await b.workspace.open(input),{status:'ready'});
    const before=[...b.shown],status=b.statuses.at(-1);fail?first.reject(Error('private')):first.resolve(response());
    await old;assert.deepEqual(b.shown,before);assert.equal(b.statuses.at(-1),status);
  }
});

test('current entitlement revocation in the composed server path denies without displaying private content',async()=>{
  const f=payrollReviewFixture(),b=browserFixture(data=>f.make().readPayroll({auth:structuredClone(f.auth),data}));
  b.workspace.selectPayroll(selection);let revoked=false;
  f.onRead(path=>{if(path.startsWith('sensitivePayrollForms/')&&!revoked){revoked=true;f.profile.sensitiveVaultAccess=false;}});
  assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});assert.equal(b.shown.length,0);assert.equal(b.statuses.at(-1),'unavailable');
});

test('silent UID drift project selection close and clear callback invalidation prevent stale dispatch and response display',async()=>{
  const drift=browserFixture(async()=>response());drift.workspace.selectPayroll(selection);drift.auth.currentUser={uid:'reviewer-2'};
  await drift.workspace.open(input);assert.equal(drift.calls(),0);
  for(const transition of [b=>b.workspace.selectPayroll({...selection,projectId:'project-2'}),b=>b.workspace.close(),b=>b.setMode('disabled')]){
    const p=deferred(),b=browserFixture(()=>p.promise);b.workspace.selectPayroll(selection);const old=b.workspace.open(input);transition(b);p.resolve(response());await old;assert.equal(b.shown.length,0);
  }
  const b=browserFixture(async()=>response());b.workspace.selectPayroll(selection);b.view.clear=()=>b.workspace.close();await b.workspace.open(input);assert.equal(b.calls(),0);
});

function fakeDom(){
  const container={children:[],attributes:{},replaceChildren(...nodes){this.children=nodes;},setAttribute(k,v){this.attributes[k]=v;}};
  const document={createElement:tag=>({tag,children:[],textContent:'',appendChild(node){this.children.push(node);}})};
  return {container,document,text:()=>JSON.stringify(container.children)};
}
test('actual review DOM uses literal text with no links HTML data attributes or provider text',()=>{
  const f=fakeDom(),v=createSensitivePayrollReviewDomView(f),r=response().record;r.documentData.rows[0].workerName='<img src=private onerror=alert(1)>';
  assert.equal(v.render(r),true);assert.ok(f.text().includes('<img src=private onerror=alert(1)>'));
  assert.deepEqual(f.container.attributes,{});assert.equal(f.container.children[0].children[1].tag,'p');v.clear();assert.equal(f.container.children.length,0);
});

test('DOM reentry during initial clearing construction and final replacement preserves the newer owner',()=>{
  for(const phase of ['clear','build','replace']){
    const f=fakeDom(),v=createSensitivePayrollReviewDomView(f),old=response().record,next=structuredClone(old);next.documentData.rows[0].workerName='NEW OWNER';let reentered=false;
    const replace=f.container.replaceChildren.bind(f.container),create=f.document.createElement;
    if(phase==='build')f.document.createElement=tag=>{if(!reentered){reentered=true;v.render(next);}return create(tag);};
    else f.container.replaceChildren=(...nodes)=>{replace(...nodes);if(!reentered&&((phase==='clear'&&!nodes.length)||(phase==='replace'&&nodes.length))){reentered=true;v.render(next);}};
    assert.equal(v.render(old),false);assert.ok(f.text().includes('NEW OWNER'));
  }
});

test('composed view cannot put old contents back after Auth reset during DOM construction',async()=>{
  const f=fakeDom(),view=createSensitivePayrollReviewDomView(f),b=browserFixture(async()=>response());
  Object.assign(b.view,view);b.workspace.selectPayroll(selection);const create=f.document.createElement;let changed=false;
  f.document.createElement=tag=>{if(!changed){changed=true;b.change(null);}return create(tag);};
  assert.deepEqual(await b.workspace.open(input),{status:'unavailable'});assert.equal(f.container.children.length,0);
});

test('browser sensitive classifier stays byte-equivalent to server source and covers nested metadata without changing ordinary safety',()=>{
  const server=fs.readFileSync(new URL('../functions/sensitive-ordinary-projection.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
  const browser=fs.readFileSync(new URL('../assets/js/security/sensitive-ordinary-boundary.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(browser.split("'use strict';\n")[1],server.split("'use strict';\n")[1].split('// Only a public-safe')[0]+'export {isSensitiveOrdinaryRecord};\n');
  assert.equal(isSensitiveOrdinaryRecord({formKey:'daily-safety-meeting',documentData:{notes:'Review payroll privacy'}}),false);
  assert.equal(isSensitiveOrdinaryRecord({formKey:'daily-safety-meeting',documentData:{rows:[{bank_account_number:'synthetic'}]}}),true);
});

test('failed private-view clearing never activates a new reviewer and actual DOM hides before a clearing failure',async()=>{
  let reads=0;const b=browserFixture(async()=>{reads++;return response();});b.view.clear=()=>{throw Error('private DOM failure');};
  b.change('reviewer-2');assert.equal(b.workspace.selectPayroll(selection),false);await b.workspace.open(input);assert.equal(reads,0);
  const f=fakeDom(),view=createSensitivePayrollReviewDomView(f);assert.equal(view.render(response().record),true);assert.equal(f.container.hidden,false);
  f.container.replaceChildren=()=>{throw Error('synthetic replace failure');};assert.throws(()=>view.clear());assert.equal(f.container.hidden,true);
});

const index=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8'),projects=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const part=(source,start,end)=>{const a=source.indexOf(start),b=source.indexOf(end,a+start.length);assert.ok(a>=0&&b>a,start);return source.slice(a,b);};
function privacyVm(extra={}){
  const c=vm.createContext({window:{},...extra});const classifier=fs.readFileSync(new URL('../assets/js/security/sensitive-ordinary-boundary.js',import.meta.url),'utf8').replace('export {isSensitiveOrdinaryRecord};','');
  vm.runInContext(classifier+'\nwindow.palSensitiveOrdinaryRecord=isSensitiveOrdinaryRecord;',c);return c;
}
test('actual legacy project lookup print and export paths refuse cached sensitive payroll without dispatching',()=>{
  let dispatched=0;const c=privacyVm({canUseLegacyIncidentForm:()=>true,currentProject:{},document:{getElementById:()=>null},
    toast:()=>dispatched++,cloneForemanToolForExport:()=>{throw Error('must not clone');},openForemanExportFileWindow:()=>{throw Error('must not export');}});
  vm.runInContext(part(projects,'  function canUseLegacyFieldForm(record)','  import { PAL_FIELD_WORKFLOW'),c);
  vm.runInContext(part(projects,'  function findProjectFieldForm(formId)','  function printFieldFormSafetySheet'),c);
  vm.runInContext(part(projects,'  function savedPayrollExpenseExportDocument(form)','  function openForemanExportFileWindow'),c);
  vm.runInContext(part(projects,'  function openForemanToolPrintWindow(','  function printForemanTool()'),c);
  vm.runInContext("currentProjectFieldForms=[{id:'old-payroll',formKey:'daily-payroll',documentData:{rows:[{ssnLast4:'0000'}]}},{id:'safe',formKey:'daily-safety-meeting',documentData:{notes:'ordinary'}}];",c);
  assert.equal(c.findProjectFieldForm('old-payroll'),undefined);assert.equal(c.findProjectFieldForm('safe').id,'safe');
  assert.equal(vm.runInContext("savedPayrollExpenseExportDocument(currentProjectFieldForms[0])",c),null);
  vm.runInContext("activeForemanToolId='foreman-tool-daily-payroll';openForemanToolPrintWindow(true);",c);assert.equal(dispatched,1);
});

test('actual local draft save holds sensitive data without removing existing work and ordinary positive control still saves',()=>{
  const stored=new Map([['pal-daily-payroll','PRESERVED PRIVATE OLD DRAFT']]);let writes=0,removes=0;
  const c=privacyVm({localStorage:{setItem:(k,v)=>{writes++;stored.set(k,v);},removeItem:()=>removes++},isOwnerBoundInspectionKey:()=>false,isPalSensitiveLocalSaveKey:key=>/payroll|w4/i.test(key)});
  vm.runInContext(part(index,'    function savePalFormLocally(key, data)','    window.isPalSensitiveLocalSaveKey'),c);
  assert.equal(vm.runInContext("savePalFormLocally('daily-payroll',{rows:[{ssnLast4:'0000'}]})",c),false);
  assert.equal(vm.runInContext("savePalFormLocally('jha',{rows:[{bankAccount:'private'}]})",c),false);
  assert.equal(vm.runInContext("savePalFormLocally('jha',{notes:'ordinary hazard discussion'})",c),true);
  assert.equal(stored.get('pal-daily-payroll'),'PRESERVED PRIVATE OLD DRAFT');assert.equal(writes,1);assert.equal(removes,0);
  c.window.palSensitiveOrdinaryRecord=undefined;assert.equal(vm.runInContext("savePalFormLocally('jha',{notes:'retained on screen'})",c),false);assert.equal(writes,1);
});

test('all four older local-storage fallback writes are privacy-gated and sensitive restore preserves rather than deletes records',()=>{
  const lines=index.split(/\r?\n/);const points=lines.map((line,i)=>line.includes("localStorage.setItem('pal-' + key")?i:-1).filter(i=>i>=0);
  assert.equal(points.length,4);for(const i of points)assert.ok(lines[i-1].includes('window.palSensitiveOrdinaryRecord'));
  const restore=part(index,'    function restoreForms()','    function toastPalMessage(');
  assert.ok(restore.includes('window.palSensitiveOrdinaryRecord({ formKey:key, documentData:data })'));
  assert.ok(!restore.includes('localStorage.removeItem'));
  assert.ok(projects.includes("if (!publicNewHireIntakeId || id !== publicNewHireIntakeId) return toast('Use the protected vault-review workflow."));
  const backup=part(projects,'  async function exportAdminDataSnapshot()','  async function saveEmailAccessGrant(');
  assert.ok(backup.includes('Browser export unavailable'));assert.ok(!backup.includes('getDocs('));
});
