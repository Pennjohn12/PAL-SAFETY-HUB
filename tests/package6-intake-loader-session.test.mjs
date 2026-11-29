// Actual saved-page loader with synthetic database/render ports; no SDK/browser proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const start=page.indexOf('  async function loadNewHireIntakes(force = false) {');
const end=page.indexOf('  async function archiveNewHireIntake(',start);
assert.ok(start>0&&end>start);
const declaration=page.match(/  let newHireIntakeLoadGeneration = 0;/)?.[0];
assert.ok(declaration);
function fixture(){
 const requests=[],renders=[],errors=[],messages=[];
 const element={set innerHTML(value){messages.push(value);}};
 const c=vm.createContext({currentUser:{uid:'office-A'},auth:{currentUser:{uid:'office-A'}},employeeCenterAuthGeneration:0,
  allNewHireIntakes:[],isOfficeRole:()=>true,db:{},collection:()=>({}),orderBy:()=>({}),query:()=>({}),
  getDocs:()=>new Promise((resolve,reject)=>requests.push({resolve,reject})),activeNewHireIntakeRecords:rows=>rows,
  renderNewHireIntakes:()=>renders.push('intakes'),renderRecentHires:()=>renders.push('recent'),
  document:{getElementById:()=>element},console:{error:(...args)=>errors.push(args)}});
 vm.runInContext(declaration+'\n'+page.slice(start,end),c);
 return {c,requests,renders,errors,messages,run:()=>c.loadNewHireIntakes(true),resolve:(i,id)=>requests[i].resolve({docs:[{id,data:()=>({name:'Synthetic'})}]})};
}
test('intake loader discards returned records after same-UID auth replacement',async()=>{
 const x=fixture(),pending=x.run();assert.equal(x.requests.length,1);x.c.auth.currentUser={uid:'office-A'};
 x.resolve(0,'stale');await pending;assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.renders.length,0);
});
for(const change of ['logout','page-account','auth-generation','role']) for(const rejection of [false,true]) test('intake loader suppresses stale '+change+' / rejection='+rejection,async()=>{
 const x=fixture(),pending=x.run();assert.equal(x.requests.length,1);
 if(change==='logout'){x.c.currentUser=null;x.c.auth.currentUser=null;}
 if(change==='page-account')x.c.currentUser={uid:'office-A'};
 if(change==='auth-generation')++x.c.employeeCenterAuthGeneration;
 if(change==='role')x.c.isOfficeRole=()=>false;
 if(rejection)x.requests[0].reject(new Error('synthetic-private-data'));else x.resolve(0,'old');await pending;
 assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.renders.length,0);assert.equal(x.errors.length,0);assert.equal(x.messages.length,0);
});
test('intake loader suppresses superseded failure after newer success',async()=>{
 const x=fixture(),old=x.run(),fresh=x.run();x.resolve(1,'new');await fresh;x.requests[0].reject(new Error('private'));await old;
 assert.equal(x.c.allNewHireIntakes[0].id,'new');assert.equal(x.messages.length,0);assert.equal(x.errors.length,0);
});
test('current intake failure shows only fixed safe error and preserves existing rows',async()=>{
 const x=fixture();x.c.allNewHireIntakes=[{id:'existing'}];const pending=x.run();x.requests[0].reject(new Error('synthetic-private-data'));await pending;
 assert.equal(x.c.allNewHireIntakes[0].id,'existing');assert.equal(x.messages.length,1);assert.ok(!x.messages[0].includes('synthetic-private-data'));assert.equal(x.errors.length,0);
});
for(const change of ['no-auth','no-page-user','non-office','uid-mismatch']) test('intake loader rejects before read: '+change,async()=>{
 const x=fixture();if(change==='no-auth')x.c.auth.currentUser=null;if(change==='no-page-user')x.c.currentUser=null;
 if(change==='non-office')x.c.isOfficeRole=()=>false;if(change==='uid-mismatch')x.c.auth.currentUser={uid:'other'};
 await x.run();assert.equal(x.requests.length,0);assert.equal(x.renders.length,0);
});
test('current Office load publishes active records and both views',async()=>{
 const x=fixture(),pending=x.run();x.resolve(0,'current');await pending;
 assert.equal(x.c.allNewHireIntakes[0].id,'current');assert.deepEqual(x.renders,['intakes','recent']);
});
test('denied newer invocation invalidates an older pending response',async()=>{
 const x=fixture(),old=x.run();x.c.isOfficeRole=()=>false;await x.run();x.c.isOfficeRole=()=>true;
 x.resolve(0,'old');await old;assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.renders.length,0);assert.equal(x.requests.length,1);
});
test('failed latest read does not resurrect an older successful response',async()=>{
 const x=fixture(),old=x.run(),fresh=x.run();x.requests[1].reject(new Error('latest failed'));await fresh;x.resolve(0,'old');await old;
 assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.renders.length,0);assert.equal(x.messages.length,1);
});
test('intake loader keeps newest response when reads settle out of order',async()=>{
 const x=fixture(),old=x.run(),fresh=x.run();x.resolve(1,'new');await fresh;x.resolve(0,'old');await old;
 assert.equal(x.c.allNewHireIntakes[0].id,'new');assert.equal(x.renders.length,2);
});
for(const stale of [false,true]) test('actual uploader plus actual loader preserve the account boundary; stale='+stale,async()=>{
 const x=fixture(),writes=[],reopens=[];let arrived;
 const arrival=new Promise(resolve=>arrived=resolve),getDocs=x.c.getDocs;
 Object.assign(x.c,{currentNewHireReviewId:'intake-A',sensitiveApprovalRecoveryContextGeneration:0,
  requireCloudConnection:()=>true,storage:{},ref:(_s,path)=>({path}),uploadBytes:async()=>{},
  getDownloadURL:async()=> 'https://example.invalid/synthetic',doc:(_db,_collection,id)=>({id}),
  updateDoc:async(ref,data)=>writes.push({ref,data}),serverTimestamp:()=>0,logAuditEvent:async()=>{},
  toast:()=>{},openNewHireReview:id=>reopens.push(id),getDocs:()=>{const pending=getDocs();arrived();return pending;},
  document:{getElementById:id=>id==='newhire-cert-upload'?{files:[{name:'synthetic.pdf'}]}:{classList:{contains:()=>true}}}});
 x.c.allNewHireIntakes=[{id:'intake-A',certFiles:[]}];
 const a=page.indexOf('  async function uploadNewHireCertFiles() {'),b=page.indexOf('  // FORM_LAUNCHER_SAFE_ORIENTATION_PHASE1_',a);
 assert.ok(a>0&&b>a);vm.runInContext(page.slice(a,b),x.c);
 const pending=x.c.uploadNewHireCertFiles();await arrival;
 if(stale)x.c.auth.currentUser={uid:'office-A'};
 x.resolve(0,'refreshed');await pending;
 assert.equal(writes.length,1);assert.equal(writes[0].ref.id,'intake-A','previously dispatched write remains original');
 assert.equal(x.c.allNewHireIntakes[0].id,stale?'intake-A':'refreshed');assert.equal(x.renders.length,stale?0:2);assert.equal(reopens.length,stale?0:1);
});
