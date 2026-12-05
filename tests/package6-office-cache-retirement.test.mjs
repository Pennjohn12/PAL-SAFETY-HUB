// Actual saved Auth callback, synthetic UI/identity ports. No SDK/browser claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=page.indexOf('  onAuthStateChanged(auth, async user => {'),end=page.indexOf('  function updateUserUI(',start);
assert.ok(start>0&&end>start);
function body(name){const a=page.search(new RegExp('  (?:async )?function '+name+'\\('));assert.ok(a>0);const m=/\n  (?:async )?function /.exec(page.slice(a+1));assert.ok(m);return page.slice(a,a+1+m.index);}
function fixture(){
 let handler;const elements=new Map(),effects=[],get=id=>{if(!elements.has(id)){let text='prior name/url',html='prior name/url';elements.set(id,{value:'prior value',disabled:false,onclick:'prior callback',open:true,
  get textContent(){return text;},set textContent(v){text=String(v);html=String(v);},get innerHTML(){return html;},set innerHTML(v){html=String(v);text=String(v);},style:{},querySelector:selector=>get(id+selector),classList:{add:()=>{elements.get(id).open=true;},remove:()=>{elements.get(id).open=false;}}});}return elements.get(id);};
 const c=vm.createContext({safetyRecordOptionGenerations:{type:0,topic:0},URLSearchParams,auth:{currentUser:null},currentUser:{uid:'old-office'},currentUserProfile:{role:'office'},employeeCenterAuthGeneration:0,
  allEmployees:[{id:'prior-employee'}],allNewHireIntakes:[{id:'prior-intake'}],allSafetyRecordFieldForms:[{id:'prior-form'}],selectedSafetyRecordEmployee:{id:'prior-employee'},currentNewHireReviewId:'prior-intake',
  allEmployeeSafetyRecords:[{id:'prior-result'}],filteredEmployeeSafetyRecords:[{id:'prior-result'}],currentEmployeeId:'prior-employee',currentCertificationUploadedAt:'prior-date',expandedEmployeeCardId:'prior-employee',
  safetyRecordDocumentTypes:['prior custom'],safetyRecordTopics:['prior topic'],DEFAULT_SAFETY_DOCUMENT_TYPES:['Default'],DEFAULT_SAFETY_TOPICS:['Topic'],
  newHireIntakeLoadGeneration:0,workforceOverviewLoadGeneration:0,workforceStatusLoadGeneration:0,safetyRecordCenterLoadGeneration:0,
  esc:x=>String(x).replaceAll('&','&amp;').replaceAll('"','&quot;'),saveEmployee:()=>{},retireDocumentMfaChallenge:()=>{},signOut:async()=>{},
  allProjects:[{id:'keep-project'}],currentPublicNewHireIntake:{id:'keep-public'},currentNewHireOrientationId:'keep-orientation',publicNewHireIntakeLoaded:true,
  onAuthStateChanged:(_auth,fn)=>handler=fn,retireNewHireW4Form:()=>{},sensitiveDocumentMfaChallenge:{accountChanged:()=>{}},closeProtectedPayrollReview:()=>{},
  clearSensitiveVaultView:()=>{},sensitiveDocumentJourney:{clear:()=>{}},sensitiveUploadBatchRecovery:{invalidate:()=>{}},clearMyEmployeeCenterPrivateState:()=>{},resetLocalBackupVerification:()=>{},
  window:{location:{search:''}},publicSafetySignProjectId:null,publicDailyAccessToken:null,publicTicketSignProjectId:null,publicNewHireIntakeId:null,
  unsubProjects:null,unsubProjectDetail:null,document:{getElementById:get},showView:view=>effects.push(view),updateUserUI:()=>{},showVerificationPending:()=>{},
  localStorage:{setItem:()=>{throw Error('persistence');},removeItem:()=>{throw Error('persistence');}},fetch:()=>{throw Error('network');}});
 const declarations=['orientationInviteFormGeneration','employeeListLoadGeneration','certEmailPreviewLoadGeneration','certificationFormGeneration','employeeFormGeneration','intakeFormGeneration'].map(n=>{const d=page.match(new RegExp('  let '+n+' = 0;'))?.[0];assert.ok(d);return d;}).join('\n');
 vm.runInContext(declarations+'\n'+body('clearOfficeDocumentCacheState')+'\n'+body('doLogout')+'\n'+page.slice(start,end),c);return {c,get,elements,effects,run:user=>handler(user)};
}
for(const user of [null,{uid:'new-office',emailVerified:false}]) test('Auth transition retires prior Office document caches: '+(user?.uid||'logout'),async()=>{
 const x=fixture();x.c.auth.currentUser=user;await x.run(user);
 assert.equal(x.c.allEmployees.length,0);assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.c.allSafetyRecordFieldForms.length,0);
 assert.equal(x.c.selectedSafetyRecordEmployee,null);assert.equal(x.c.currentNewHireReviewId,null);
});
test('retirement clears derived memory and Office DOM without destroying controls or public state',()=>{
 const x=fixture();for(const id of ['modal-employee-detail','modal-newhire-review','modal-new-employee','modal-certification','public-form','cert-email-body','employees-list-main','employees-list','safety-record-results'])x.get(id);
 x.c.clearOfficeDocumentCacheState();x.c.clearOfficeDocumentCacheState();
 for(const name of ['allEmployees','allNewHireIntakes','allSafetyRecordFieldForms','allEmployeeSafetyRecords','filteredEmployeeSafetyRecords'])assert.equal(x.c[name].length,0);
 for(const name of ['selectedSafetyRecordEmployee','currentEmployeeId','currentCertificationUploadedAt','currentNewHireReviewId'])assert.equal(x.c[name],null);
 assert.equal(x.c.expandedEmployeeCardId,'');assert.deepEqual([...x.c.safetyRecordDocumentTypes],['Default']);
 assert.equal(x.get('employees-list-main').textContent,'');assert.equal(x.get('employees-list').textContent,'');assert.equal(x.get('cert-email-body').value,'');
 assert.equal(x.get('safety-record-package-button').disabled,true);assert.equal(x.get('safety-record-employee-name').textContent,'No employee selected');
 for(const id of ['modal-employee-detail','modal-newhire-review','modal-new-employee','modal-certification']){assert.equal(x.get(id).open,false);assert.equal(x.get(id).innerHTML,'prior name/url','modal controls preserved');}
 for(const id of ['emp-name','emp-notes','cert-file','newhire-cert-upload','safety-record-employee-search'])assert.equal(x.get(id).value,'');
 assert.equal(x.get('save-employee-btn').onclick,x.c.saveEmployee);assert.equal(x.get('cert-type').value,'OSHA 30');
 assert.equal(x.get('public-form').value,'prior value');assert.equal(x.get('public-form').open,true);assert.equal(x.c.currentPublicNewHireIntake.id,'keep-public');assert.equal(x.c.currentNewHireOrientationId,'keep-orientation');assert.equal(x.c.allProjects[0].id,'keep-project');
});
test('retirement tolerates absent DOM',()=>{const x=fixture();x.c.document.getElementById=()=>null;x.c.clearOfficeDocumentCacheState();assert.equal(x.c.allEmployees.length,0);});
test('actual same-UID callback retires data before public already-loaded route',async()=>{
 const x=fixture(),user={uid:'old-office',emailVerified:true};x.c.auth.currentUser=user;x.c.publicNewHireIntakeId='public-token';
 await x.run(user);assert.equal(x.c.allEmployees.length,0);assert.equal(x.c.currentPublicNewHireIntake.id,'keep-public');assert.equal(x.c.publicNewHireIntakeId,'public-token');assert.deepEqual(x.effects,['view-public-newhire-intake']);
});
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
for(const failure of [false,true]) test('actual logout retires immediately before signOut settles; failure='+failure,async()=>{
 const x=fixture(),gate=deferred();x.c.signOut=()=>gate.promise;const pending=x.c.doLogout();
 assert.equal(x.c.allEmployees.length,0);assert.equal(x.c.currentNewHireReviewId,null);assert.equal(x.get('cert-email-body').value,'');assert.equal(x.effects.length,0);
 if(failure){gate.reject(Error('signout failed'));await assert.rejects(pending,/signout failed/);assert.equal(x.effects.length,0);}else{gate.resolve();await pending;assert.deepEqual(x.effects,['view-login']);}
});
function loaderFixture(name){
 const x=fixture(),requests=[],renders=[];x.c.currentUser={uid:'office'};x.c.auth.currentUser={uid:'office'};
 Object.assign(x.c,{isOfficeRole:()=>true,db:{},collection:()=>({}),getActiveEmployeeListElement:()=>x.get('employees-list-main'),
  getDocs:()=>new Promise((resolve,reject)=>requests.push({resolve,reject})),activeEmployeeRecords:rows=>rows.filter(r=>!r.archived),
  renderEmployeesList:()=>renders.push('employees'),renderCertEmailPreview:()=>renders.push('preview'),console:{error:()=>{throw Error('raw log');}}});
 vm.runInContext(body(name),x.c);
 const snap=id=>({docs:[{id,data:()=>({name:id})}],forEach:fn=>fn({id,data:()=>({name:id})})});
 return {...x,requests,renders,snap,load:(force=true)=>x.c[name](force)};
}
for(const name of ['loadEmployees','loadCertEmailPreview']){
 for(const failure of [false,true]) test(name+' cannot refill or repaint after actual logout; failure='+failure,async()=>{
  const x=loaderFixture(name),pending=x.load();assert.equal(x.requests.length,1);const out=x.c.doLogout();await out;
  if(failure)x.requests[0].reject(Error('private'));else x.requests[0].resolve(x.snap('late'));await pending;
  assert.equal(x.c.allEmployees.length,0);assert.equal(x.renders.length,0);assert.equal(x.get('employees-list-main').textContent,'');assert.equal(x.get('cert-email-summary').textContent,'');
 });
 test(name+' latest request publishes sorted active rows',async()=>{
  const x=loaderFixture(name),old=x.load(),latest=x.load();const docs=[{id:'z',data:()=>({name:'Zulu'})},{id:'a',data:()=>({name:'Alpha'})},{id:'hidden',data:()=>({archived:true})}];
  x.requests[1].resolve({docs,forEach:fn=>docs.forEach(fn)});await latest;x.requests[0].resolve(x.snap('old'));await old;
  assert.deepEqual(Array.from(x.c.allEmployees,r=>r.id),['a','z']);assert.equal(x.renders.length,1);
 });
 test(name+' denied entry invalidates older request',async()=>{
  const x=loaderFixture(name),old=x.load();x.c.isOfficeRole=()=>false;await x.load();x.c.isOfficeRole=()=>true;x.requests[0].resolve(x.snap('old'));await old;assert.equal(x.requests.length,1);assert.equal(x.renders.length,0);
 });
 test(name+' current error is fixed and does not disclose exception',async()=>{
  const x=loaderFixture(name),pending=x.load();x.requests[0].reject(Error('PRIVATE_TOKEN'));await pending;assert.equal(x.renders.length,0);
  const el=x.get(name==='loadEmployees'?'employees-list-main':'cert-email-summary');assert.ok(el.innerHTML.includes('Could not load'));assert.ok(!el.innerHTML.includes('PRIVATE_TOKEN'));
 });
 test(name+' actual new-account callback retires a pending old read',async()=>{
  const x=loaderFixture(name),pending=x.load(),user={uid:'new',emailVerified:false};x.c.auth.currentUser=user;await x.run(user);
  x.requests[0].resolve(x.snap('old'));await pending;assert.equal(x.c.allEmployees.length,0);assert.equal(x.renders.length,0);
 });
 test(name+' parse failure cannot partially overwrite the cache',async()=>{
  const x=loaderFixture(name),prior=x.c.allEmployees,pending=x.load();const docs=[{id:'partial',data:()=>({name:'First'})},{id:'bad',data:()=>{throw Error('private');}}];
  x.requests[0].resolve({docs,forEach:fn=>docs.forEach(fn)});await pending;assert.equal(x.c.allEmployees,prior);assert.equal(x.renders.length,0);
 });
}
test('cached certification preview still requires Office authority',async()=>{
 const x=loaderFixture('loadCertEmailPreview');x.c.isOfficeRole=()=>false;await x.load(false);assert.equal(x.requests.length,0);assert.equal(x.renders.length,0);
});
test('actual safety-record detail does not remain visible after actual Auth retirement',async()=>{
 const x=fixture();x.c.allEmployeeSafetyRecords=[{id:'private-result',title:'Prior Employee Detail'}];
 Object.assign(x.c,{safetyRecordDetailFields:()=>[['Employee','Prior Employee']],canUseLegacyFieldForm:()=>true,toast:()=>{}});
 vm.runInContext(body('openSafetyRecordResultDetail'),x.c);x.c.openSafetyRecordResultDetail('private-result');
 assert.ok(x.get('report-detail-grid').innerHTML.includes('Prior Employee'));await x.run(null);
 assert.equal(x.get('report-detail-grid').textContent,'');assert.equal(x.get('modal-report-detail').open,false);
 assert.equal(x.get('modal-report-detail').querySelector('h3').textContent,'Daily Report Details');
});
