import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const candidate=fs.readFileSync(new URL('../projects.html',import.meta.url));
const source=candidate.toString('utf8');
const begin='  // P6_PROTECTED_PAYROLL_HOST_BEGIN',end='  // P6_PROTECTED_PAYROLL_HOST_END';
assert.equal(source.split(begin).length,2);assert.equal(source.split(end).length,2);
const block=source.slice(source.indexOf(begin),source.indexOf(end)+end.length);
function classList(active=true){let value=active;return {contains:name=>name==='active'&&value,add:name=>{if(name==='active')value=true;},remove:name=>{if(name==='active')value=false;}};}
function fixture({enabled=false}={}){
  const nodes={
    'protected-payroll-review-host':{hidden:true,isConnected:true,children:[],replaceChildren(){this.children=[];}},
    'protected-payroll-review-launch':{hidden:true},
    'view-detail':{classList:classList()},
    'view-projects':{classList:classList(false)},
    'tab-field-forms':{classList:classList()}
  };
  const listeners=new Map(),calls={factory:0,observer:0,providers:0,callable:0,ids:0},panels=[];
  const app={options:{projectId:'pal-safety-hub-staging'}},auth={app,currentUser:{uid:'synthetic-A'}};
  const document={getElementById:id=>nodes[id]||null,querySelectorAll:query=>query==='.view'?[nodes['view-detail'],nodes['view-projects']]:[]};
  const context={PAL_IS_STAGING:true,linkedHistoryApp:app,auth,currentUser:{uid:'synthetic-A'},currentProject:{id:'project-1'},document,
    onIdTokenChanged(){calls.observer++;},
    linkedHistoryGetFunctions(){calls.providers++;},
    linkedHistoryCallable(){calls.callable++;},
    crypto:{randomUUID(){return 'synthetic-correlation-'+(++calls.ids);}},
    window:{addEventListener(name,callback,options){if(!listeners.has(name))listeners.set(name,[]);listeners.get(name).push({callback,options});}}
  };
  let construct=()=>{};
  context.createSensitivePayrollReviewPanel=options=>{
    calls.factory++;
    const marker={privateText:'synthetic private',hidden:false};
    options.host.children.push(marker);
    const panel={options,marker,closes:0,onClose:null,close(){this.closes++;this.marker.hidden=true;this.marker.privateText='';this.onClose?.();}};
    panels.push(panel);construct(panel);return panel;
  };
  vm.createContext(context);
  context.retireDocumentMfaChallenge=()=>{};
  const evaluated=enabled?block.replace('const PAL_PAYROLL_REVIEW_UI_ENABLED = false;','const PAL_PAYROLL_REVIEW_UI_ENABLED = true;'):block;
  new vm.Script(evaluated).runInContext(context);
  return {nodes,context,calls,panels,listeners,app,auth,document,
    construct:fn=>construct=fn,open:()=>context.window.openProtectedPayrollReview(),
    close:()=>context.closeProtectedPayrollReview(),dispatch:name=>{for(const item of listeners.get(name)||[])item.callback();},
    host:nodes['protected-payroll-review-host']};
}
function actualFunction(name){
  const start=source.indexOf('  function '+name+'(')>=0?source.indexOf('  function '+name+'('):source.indexOf('  async function '+name+'(');
  assert.ok(start>=0);const stop=source.indexOf('\n  }',start);assert.ok(stop>start);
  return source.slice(start,stop+4);
}
// Preservation/raw-byte proof belongs to the exact integration receipt, not
// a permanent test pin to John's unrelated unstaged ticket edits.
test('integrated host remains literally disabled with one owned host block',()=>{
  assert.equal(source.split(begin).length,2);assert.equal(source.split(end).length,2);
  assert.match(block,/const PAL_PAYROLL_REVIEW_UI_ENABLED = false;/);
});

test('candidate adds only a hidden dedicated host and uses existing same-app contracts with no private fallback',()=>{
  assert.match(source,/<div id="protected-payroll-review-launch" hidden>/);
  assert.match(source,/<section id="protected-payroll-review-host" hidden aria-label="Protected payroll review workspace"><\/section>/);
  assert.match(source,/signOut, onAuthStateChanged, onIdTokenChanged, updateProfile/);
  assert.match(source,/import \{ createSensitivePayrollReviewPanel \} from "\.\/assets\/js\/security\/sensitive-payroll-review-panel\.js";/);
  assert.match(block,/app:linkedHistoryApp,auth/);assert.match(block,/getFunctions:linkedHistoryGetFunctions,httpsCallable:linkedHistoryCallable/);
  assert.doesNotMatch(block,/initializeApp|getAuth\(|localStorage|sessionStorage|currentUserProfile|isOfficeRole|email|fetch\(|addDoc|readPayroll|record\./);
  for(const name of ['openProject','backToProjects','closeProjectSectionWindow','showView','switchTab','doLogout','switchMainTab','openForemanToolModal','openProjectFieldFormsMenu','openFieldFormDetail'])
    assert.match(actualFunction(name),/\{\r?\n(?:    (?:if \(id !== 'view-login'\) )?retireDocumentMfaChallenge\(\);\r?\n)?    closeProtectedPayrollReview\(\);/);
  assert.match(source,/onAuthStateChanged\(auth, async user => \{\r?\n    void sensitiveDocumentMfaChallenge.accountChanged\(\);\r?\n    closeProtectedPayrollReview\(\);/);
});
test('literal disabled host never constructs a panel observer provider or request including explicit entry',()=>{
  const p=fixture();assert.equal(p.nodes['protected-payroll-review-launch'].hidden,true);
  p.open();p.dispatch('pagehide');p.dispatch('popstate');
  assert.deepEqual(p.calls,{factory:0,observer:0,providers:0,callable:0,ids:0});
  assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);
});
test('explicit mount requires matching Staging app Auth user project and visible connected host',()=>{
  for(const denial of ['environment','project','auth-binding','auth-uid','no-user','no-project','view','tab','detached']){
    const p=fixture({enabled:true});
    if(denial==='environment')p.context.PAL_IS_STAGING=false;
    if(denial==='project')p.app.options.projectId='pal-safety-hub';
    if(denial==='auth-binding')p.auth.app={};
    if(denial==='auth-uid')p.auth.currentUser.uid='synthetic-B';
    if(denial==='no-user')p.context.currentUser=null;
    if(denial==='no-project')p.context.currentProject=null;
    if(denial==='view')p.nodes['view-detail'].classList.remove('active');
    if(denial==='tab')p.nodes['tab-field-forms'].classList.remove('active');
    if(denial==='detached')p.host.isConnected=false;
    p.open();assert.equal(p.calls.factory,0,denial);assert.equal(p.host.hidden,true,denial);
  }
});
test('explicit mount passes existing ports without invoking them and fences captured account project and navigation',()=>{
  const p=fixture({enabled:true});assert.equal(p.calls.factory,0);p.open();
  assert.equal(p.calls.factory,1);assert.equal(p.host.hidden,false);
  const options=p.panels[0].options;
  assert.equal(options.app,p.app);assert.equal(options.auth,p.auth);assert.equal(options.document,p.document);
  assert.equal(options.onIdTokenChanged,p.context.onIdTokenChanged);
  assert.equal(options.getFunctions,p.context.linkedHistoryGetFunctions);assert.equal(options.httpsCallable,p.context.linkedHistoryCallable);
  assert.equal(options.readActivationMode(),'enabled');assert.equal(p.calls.observer,0);assert.equal(p.calls.providers,0);
  p.context.currentProject={id:'project-2'};assert.equal(options.readActivationMode(),'disabled');
  p.context.currentProject={id:'project-1'};p.context.currentUser={uid:'synthetic-B'};p.auth.currentUser={uid:'synthetic-B'};
  assert.equal(options.readActivationMode(),'disabled');
  p.context.currentUser={uid:'synthetic-A'};p.auth.currentUser={uid:'synthetic-A'};p.nodes['tab-field-forms'].classList.remove('active');
  assert.equal(options.readActivationMode(),'disabled');p.close();
});
test('actual view switch and signout entry dispose before hiding or awaiting external signout',async()=>{
  const p=fixture({enabled:true});p.open();new vm.Script(actualFunction('showView')).runInContext(p.context);
  p.context.showView('view-projects');assert.equal(p.panels[0].closes,1);assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);
  p.nodes['view-detail'].classList.add('active');p.open();
  let finish;const pending=new Promise(resolve=>finish=resolve),order=[];
  p.panels[1].onClose=()=>order.push('closed');
  p.context.sensitiveDocumentJourney={clear(){}}; // Document orchestration has its own composed fixture.
  p.context.sensitiveUploadBatchRecovery={invalidate(){}};
  Object.assign(p.context,{employeeCenterAuthGeneration:0,retireNewHireW4Form(){},clearOfficeDocumentCacheState(){},clearSensitiveVaultView(){},clearMyEmployeeCenterPrivateState(){},resetLocalBackupVerification(){},unsubProjects:null,signOut(){order.push('signout');return pending;}});
  new vm.Script(actualFunction('doLogout')).runInContext(p.context);
  const result=p.context.doLogout();assert.deepEqual(order,['closed','signout']);assert.equal(p.host.hidden,true);
  finish();await result;assert.equal(p.calls.factory,2);
});
test('pagehide and history events remain effective across explicit remounts and do not reopen automatically',()=>{
  const p=fixture({enabled:true});
  for(const name of ['pagehide','popstate']){assert.equal(p.listeners.get(name).length,1);assert.equal(p.listeners.get(name)[0].options,undefined);}
  for(const name of ['pagehide','pagehide','popstate']){
    p.open();const panel=p.panels.at(-1),count=p.calls.factory;p.dispatch(name);p.dispatch(name);
    assert.equal(panel.closes,1);assert.equal(p.host.hidden,true);assert.equal(p.host.children.length,0);assert.equal(p.calls.factory,count);
    assert.equal(panel.options.readActivationMode(),'disabled');
  }
});
test('constructor state drift or disposal never reveals an abandoned panel and failures remain private',()=>{
  for(const reason of ['project','uid','close','throw']){
    const p=fixture({enabled:true});
    p.construct(()=>{if(reason==='project')p.context.currentProject={id:'project-2'};if(reason==='uid')p.auth.currentUser={uid:'synthetic-B'};if(reason==='close')p.close();if(reason==='throw')throw Error('PRIVATE synthetic construction failure');});
    assert.doesNotThrow(()=>p.open());assert.equal(p.host.hidden,true,reason);
    if(reason!=='throw')assert.equal(p.panels[0].closes,1,reason);
    assert.equal(p.panels[0].options.readActivationMode(),'disabled',reason);
  }
});
test('teardown reentry preserves a newer explicit panel and stale construction cannot clear it',()=>{
  const p=fixture({enabled:true});p.open();
  p.panels[0].onClose=()=>{p.panels[0].onClose=null;p.open();};
  p.close();assert.equal(p.calls.factory,2);assert.equal(p.panels[0].closes,1);assert.equal(p.panels[1].closes,0);
  assert.equal(p.host.hidden,false);assert.ok(p.host.children.includes(p.panels[1].marker));
  const q=fixture({enabled:true});let nested=false;q.construct(()=>{if(!nested){nested=true;q.open();}});q.open();
  assert.equal(q.calls.factory,2);assert.equal(q.panels[0].closes,1);assert.equal(q.panels[1].closes,0);
  assert.equal(q.host.hidden,false);assert.ok(q.host.children.includes(q.panels[1].marker));
  const replacement=fixture({enabled:true});replacement.open();
  replacement.panels[0].onClose=()=>{replacement.panels[0].onClose=null;replacement.open();};
  replacement.open();assert.equal(replacement.calls.factory,2);assert.equal(replacement.panels[0].closes,1);assert.equal(replacement.panels[1].closes,0);
  assert.equal(replacement.host.hidden,false);assert.equal(replacement.panels[1].options.readActivationMode(),'enabled');
  p.close();q.close();replacement.close();
});
