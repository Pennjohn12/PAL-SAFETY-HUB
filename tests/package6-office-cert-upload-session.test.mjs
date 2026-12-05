// Legacy Office certificate uploader, actual saved-page function, fake ports only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=page.indexOf('  async function uploadNewHireCertFiles() {');
const end=page.indexOf('  // FORM_LAUNCHER_SAFE_ORIENTATION_PHASE1_',start);
assert.ok(start>0&&end>start);
function fixture(){
 const writes=[],uploads=[],links=[],audits=[],messages=[],reopens=[];let release;
 const blocked=new Promise(resolve=>release=resolve);
 const input={files:[{name:'synthetic.pdf'}]};
 const c=vm.createContext({currentUser:{uid:'office-A'},auth:{currentUser:{uid:'office-A'}},employeeCenterAuthGeneration:0,
  sensitiveApprovalRecoveryContextGeneration:0,sensitiveVaultDownloadGeneration:0,reviewOpen:true,
  currentNewHireReviewId:'intake-A',allNewHireIntakes:[{id:'intake-A',certFiles:[]},{id:'intake-B',certFiles:[]}],
  storage:{},db:{},document:{getElementById:id=>id==='modal-newhire-review'?{classList:{contains:()=>c.reviewOpen}}:input},requireCloudConnection:()=>true,isOfficeRole:()=>true,
  ref:(_s,path)=>({path}),uploadBytes:async(ref,file)=>{uploads.push({path:ref.path,file});await blocked;},
  getDownloadURL:async ref=>{links.push(ref.path);return 'https://example.invalid/'+ref.path;},
  doc:(_db,collection,id)=>({collection,id}),updateDoc:async(ref,data)=>writes.push({ref,data}),serverTimestamp:()=>0,
  logAuditEvent:async(...args)=>audits.push(args),toast:message=>messages.push(message),console:{error:()=>{}},
  loadNewHireIntakes:async()=>{},openNewHireReview:id=>reopens.push(id)});
 vm.runInContext(page.slice(start,end),c);
 return {c,writes,uploads,links,audits,messages,reopens,release,run:()=>c.uploadNewHireCertFiles()};
}
test('Office cert upload cannot attach or publish a file after intake switch during storage await',async()=>{
 const x=fixture(),pending=x.run();assert.equal(x.uploads.length,1);
 x.c.currentNewHireReviewId='intake-B';x.release();await pending;
 assert.equal(x.writes.length,0);assert.equal(x.links.length,0);assert.equal(x.audits.length,0);assert.equal(x.reopens.length,0);
});

for(const phase of ['uploadBytes','getDownloadURL','updateDoc','logAuditEvent','loadNewHireIntakes']) for(const change of ['close','return-to-intake']) test('Office cert uploader discards old review after '+phase+' / '+change,async()=>{
 const x=fixture(),original=x.c[phase];let release,entered;
 const gate=new Promise(resolve=>release=resolve),arrival=new Promise(resolve=>entered=resolve);
 x.c[phase]=async(...args)=>{const value=await original(...args);entered();await gate;return value;};
 x.release();const pending=x.run();await arrival;
 if(change==='close')x.c.reviewOpen=false;
 else {x.c.currentNewHireReviewId='intake-B';++x.c.sensitiveApprovalRecoveryContextGeneration;x.c.currentNewHireReviewId='intake-A';++x.c.sensitiveApprovalRecoveryContextGeneration;}
 release();await pending;
 const at=['uploadBytes','getDownloadURL','updateDoc','logAuditEvent','loadNewHireIntakes'].indexOf(phase);
 assert.equal(x.links.length,at>=1?1:0);assert.equal(x.writes.length,at>=2?1:0);assert.equal(x.audits.length,at>=3?1:0);
 assert.equal(x.reopens.length,0);
 for(const write of x.writes)assert.equal(write.ref.id,'intake-A');
});
test('Office cert upload survives unrelated download epoch changes',async()=>{
 const x=fixture(),pending=x.run();++x.c.sensitiveVaultDownloadGeneration;x.release();await pending;
 assert.equal(x.writes.length,1);assert.equal(x.reopens[0],'intake-A');
});
test('Office cert upload cannot attach or publish a file after same-UID session replacement',async()=>{
 const x=fixture(),pending=x.run();x.c.auth.currentUser={uid:'office-A'};x.release();await pending;
 assert.equal(x.writes.length,0);assert.equal(x.links.length,0);assert.equal(x.audits.length,0);assert.equal(x.reopens.length,0);
});
test('unchanged Office session attaches its certificate only to the captured intake',async()=>{
 const x=fixture(),pending=x.run();x.release();await pending;
 assert.equal(x.uploads.length,1);assert.equal(x.links.length,1);assert.equal(x.writes.length,1);
 assert.equal(x.writes[0].ref.id,'intake-A');assert.equal(x.writes[0].data.certFiles.length,1);
 assert.match(x.writes[0].data.certFiles[0].path,/^newHireIntakes\/intake-A\/certs\//);
 assert.equal(x.audits.length,1);assert.equal(x.reopens[0],'intake-A');
});
for(const phase of ['getDownloadURL','updateDoc','logAuditEvent','loadNewHireIntakes']) for(const change of ['intake','logout','generation','role']) test('Office cert uploader stops stale followups after '+phase+' / '+change,async()=>{
 const x=fixture(),original=x.c[phase];let release,entered;
 const gate=new Promise(resolve=>release=resolve),arrival=new Promise(resolve=>entered=resolve);
 x.c[phase]=async(...args)=>{const value=await original(...args);entered();await gate;return value;};
 x.release();const pending=x.run();await arrival;
 if(change==='intake')x.c.currentNewHireReviewId='intake-B';
 if(change==='logout'){x.c.currentUser=null;x.c.auth.currentUser=null;}
 if(change==='generation')++x.c.employeeCenterAuthGeneration;
 if(change==='role')x.c.isOfficeRole=()=>false;
 release();await pending;
 const ordered=['getDownloadURL','updateDoc','logAuditEvent','loadNewHireIntakes'],at=ordered.indexOf(phase);
 assert.equal(x.writes.length,at>=1?1:0);
 assert.equal(x.audits.length,at>=2?1:0);
 assert.equal(x.reopens.length,0);
 for(const write of x.writes)assert.equal(write.ref.id,'intake-A','already dispatched writes retain their original target');
 for(const audit of x.audits)assert.equal(audit[1].intakeId,'intake-A');
});
test('Office cert uploader rejects a missing account or non-Office role before storage',async()=>{
 for(const change of [c=>{c.auth.currentUser=null;},c=>{c.currentUser=null;},c=>{c.isOfficeRole=()=>false;}]){
  const x=fixture();change(x.c);x.release();await x.run();assert.equal(x.uploads.length,0);assert.equal(x.writes.length,0);
 }
});
