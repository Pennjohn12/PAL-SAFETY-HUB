// Actual certification uploader; all storage/database/UI ports synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const a=page.indexOf('  async function saveCertification() {'),b=page.indexOf('  function openReportDetail(',a);
assert.ok(a>0&&b>a);
function body(name){const a=page.search(new RegExp('  (?:async )?function '+name+'\\('));assert.ok(a>0);const m=/\n  (?:async )?function /.exec(page.slice(a+1));assert.ok(m);return page.slice(a,a+1+m.index);}
function fixture(){
 let release;const gate=new Promise(r=>release=r),writes=[],uploads=[],audits=[],reopens=[],links=[],messages=[],errors=[];
 const nodes={'cert-file':{files:[{name:'synthetic.pdf',type:'application/pdf',size:8}]},'cert-type':{value:'OSHA 30'},'cert-custom-title':{value:''},
  'cert-issue-date':{value:'2026-01-01'},'cert-exp-date':{value:'2027-01-01'},'save-cert-btn':{},'modal-certification':{classList:{contains:()=>true}},'modal-employee-detail':{classList:{contains:()=>true}}};
 const get=id=>{if(!nodes[id])nodes[id]={value:'',textContent:'',style:{}};const node=nodes[id];if(!node.classList?.add){node.open=true;node.classList={contains:()=>node.open,add:()=>node.open=true,remove:()=>node.open=false};node.querySelector=()=>null;}return node;};
 const c=vm.createContext({currentUser:{uid:'office-A',displayName:'Office A'},auth:{currentUser:{uid:'office-A'}},employeeCenterAuthGeneration:0,currentEmployeeId:'employee-A',currentCertificationUploadedAt:null,
  allEmployees:[{id:'employee-A',name:'A',certifications:[{uploadedAt:'old',title:'Old'}]},{id:'employee-B',name:'B'}],requireCloudConnection:()=>true,isOfficeRole:()=>true,
  document:{getElementById:get},storage:{},db:{},ref:(_s,path)=>({path}),uploadBytes:async(ref)=>{uploads.push(ref.path);await gate;},
  getDownloadURL:async ref=>{links.push(ref.path);return 'https://example.invalid/file';},doc:(_db,collection,id)=>({collection,id}),
  updateDoc:async(ref,data)=>writes.push({ref,data}),arrayUnion:x=>x,logAuditEvent:async(...args)=>audits.push(args),
  loadEmployees:async()=>{},openEmployeeDetail:id=>reopens.push(id),toast:m=>messages.push(m),console:{error:(...args)=>errors.push(args)},
  activeCertifications:x=>x||[],updateCertification:()=>{},saveEmployee:()=>{},esc:x=>String(x),
  employeeFormGeneration:0,safetyRecordOptionGenerations:{type:0,topic:0},orientationInviteFormGeneration:0,intakeFormGeneration:0,employeeListLoadGeneration:0,certEmailPreviewLoadGeneration:0,newHireIntakeLoadGeneration:0,workforceOverviewLoadGeneration:0,workforceStatusLoadGeneration:0,safetyRecordCenterLoadGeneration:0,
  allNewHireIntakes:[],allSafetyRecordFieldForms:[],allEmployeeSafetyRecords:[],filteredEmployeeSafetyRecords:[],selectedSafetyRecordEmployee:null,expandedEmployeeCardId:'',currentNewHireReviewId:null,
  safetyRecordDocumentTypes:[],safetyRecordTopics:[],DEFAULT_SAFETY_DOCUMENT_TYPES:[],DEFAULT_SAFETY_TOPICS:[]});
 const declaration=page.match(/  let certificationFormGeneration = 0;/)?.[0];assert.ok(declaration);
 vm.runInContext(declaration+'\n'+['closeModal','resetCertificationForm','openCertificationModal','editCertification','clearOfficeDocumentCacheState'].map(body).join('\n')+'\n'+page.slice(a,b),c);
 return {c,nodes,get,writes,uploads,audits,reopens,links,messages,errors,release,run:()=>c.saveCertification()};
}
test('employee certification upload cannot attach employee-A storage to employee-B after selection changes',async()=>{
 const x=fixture(),pending=x.run();assert.match(x.uploads[0],/^employees\/employee-A\//);x.c.currentEmployeeId='employee-B';x.release();await pending;
 assert.equal(x.writes.length,0);assert.equal(x.links.length,0);assert.equal(x.audits.length,0);
});
const phases=['uploadBytes','getDownloadURL','updateDoc','logAuditEvent','loadEmployees'];
for(const phase of phases) for(const failure of [false,true]) test('certification stale '+phase+' completion; failure='+failure,async()=>{
 const x=fixture(),original=x.c[phase];let entered,resolve,reject;
 const arrival=new Promise(r=>entered=r),gate=new Promise((a,b)=>{resolve=a;reject=b;});
 x.c[phase]=async(...args)=>{const value=await original(...args);entered();await gate;return value;};x.release();const pending=x.run();await arrival;
 x.c.closeModal('modal-certification');x.c.openCertificationModal('employee-B');x.get('save-cert-btn').textContent='New form';
 if(failure)reject(Error('private'));else resolve();await pending;const at=phases.indexOf(phase);
 assert.equal(x.links.length,at>=1?1:0);assert.equal(x.writes.length,at>=2?1:0);assert.equal(x.audits.length,at>=3?1:0);assert.equal(x.reopens.length,0);assert.equal(x.messages.length,0);assert.equal(x.errors.length,0);
 assert.equal(x.get('save-cert-btn').textContent,'New form');for(const write of x.writes)assert.equal(write.ref.id,'employee-A');
});
for(const change of ['close-reopen','A-B-A','edit-mode','reset','retirement']) test('actual certification lifecycle invalidates pending upload: '+change,async()=>{
 const x=fixture(),pending=x.run();
 if(change==='close-reopen'){x.c.closeModal('modal-certification');x.c.openCertificationModal('employee-A');}
 if(change==='A-B-A'){x.c.openCertificationModal('employee-B');x.c.openCertificationModal('employee-A');}
 if(change==='edit-mode')x.c.editCertification('employee-A','old');
 if(change==='reset')x.c.resetCertificationForm();if(change==='retirement')x.c.clearOfficeDocumentCacheState();
 x.release();await pending;assert.equal(x.links.length,0);assert.equal(x.writes.length,0);assert.equal(x.reopens.length,0);assert.equal(x.messages.length,0);
});
test('newer certification submission supersedes earlier upload',async()=>{
 const x=fixture(),first=x.run(),second=x.run();x.release();await Promise.all([first,second]);assert.equal(x.uploads.length,2);assert.equal(x.writes.length,1);assert.equal(x.audits.length,1);assert.equal(x.reopens.length,1);
});
test('valid certification uses captured metadata despite edits during upload',async()=>{
 const x=fixture(),file=x.nodes['cert-file'].files[0],pending=x.run();x.nodes['cert-issue-date'].value='changed';x.nodes['cert-exp-date'].value='changed';x.c.currentUser.displayName='Changed';file.name='changed.pdf';file.size=999;file.type='changed';x.c.allEmployees[0].name='Changed';
 x.release();await pending;assert.equal(x.writes.length,1);const cert=x.writes[0].data.certifications;
 assert.equal(cert.issueDate,'2026-01-01');assert.equal(cert.expirationDate,'2027-01-01');assert.equal(cert.uploadedBy,'Office A');assert.equal(cert.fileName,'synthetic.pdf');assert.equal(cert.mimeType,'application/pdf');
 assert.equal(x.audits[0][1].fileSize,8);assert.equal(x.audits[0][1].employeeName,'A');assert.deepEqual(x.reopens,['employee-A']);assert.deepEqual(x.messages,['Certification uploaded']);
});
for(const change of ['role','missing-auth','edit-mode']) test('certification entry refuses '+change,async()=>{
 const x=fixture();if(change==='role')x.c.isOfficeRole=()=>false;if(change==='missing-auth')x.c.auth.currentUser=null;if(change==='edit-mode')x.c.currentCertificationUploadedAt='old';x.release();await x.run();assert.equal(x.uploads.length,0);assert.equal(x.writes.length,0);
});
test('current certification failure uses fixed error and restores its own button',async()=>{
 const x=fixture();x.c.uploadBytes=async()=>{throw Error('PRIVATE');};await x.run();assert.deepEqual(x.messages,['Could not upload certification']);assert.equal(x.get('save-cert-btn').disabled,false);assert.equal(x.errors.length,0);
});
for(const retired of [false,true]) test('actual certification uploader and actual employee refresh compose; retired='+retired,async()=>{
 const x=fixture();let entered,resolve;const arrival=new Promise(r=>entered=r),gate=new Promise(r=>resolve=r);const renders=[];
 Object.assign(x.c,{getActiveEmployeeListElement:()=>x.get('employees-list-main'),collection:()=>({}),activeEmployeeRecords:rows=>rows,
  getDocs:()=>{entered();return gate;},renderEmployeesList:()=>renders.push('render')});vm.runInContext(body('loadEmployees'),x.c);
 x.release();const pending=x.run();await arrival;if(retired)x.c.clearOfficeDocumentCacheState();
 resolve({forEach:fn=>fn({id:'employee-A',data:()=>({name:'A'})})});await pending;
 assert.equal(x.writes.length,1);assert.equal(x.writes[0].ref.id,'employee-A');assert.equal(renders.length,retired?0:1);assert.equal(x.reopens.length,retired?0:1);
 assert.equal(x.c.allEmployees.length,retired?0:1);assert.equal(x.messages.length,retired?0:1);
});
test('employee certification upload cannot continue under replacement same-UID account',async()=>{
 const x=fixture(),pending=x.run();x.c.auth.currentUser={uid:'office-A'};x.release();await pending;
 assert.equal(x.writes.length,0);assert.equal(x.links.length,0);assert.equal(x.reopens.length,0);
});
