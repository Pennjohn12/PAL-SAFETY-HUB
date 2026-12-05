// Saved-page cache writers with synthetic ports only; no SDK/browser/server claims.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
function body(name){
 const a=page.indexOf('  async function '+name+'(');assert.ok(a>0);
 const match=/\n  (?:async )?function /.exec(page.slice(a+1));assert.ok(match);
 return page.slice(a,a+1+match.index);
}
function fixture(name){
 let release,reads=0;const gate=new Promise(resolve=>release=resolve),renders=[],errors=[];
 const element={innerHTML:''};
 const snap={docs:[{id:'synthetic',data:()=>({name:'Synthetic'})}]};
 const c=vm.createContext({currentUser:{uid:'office-A'},auth:{currentUser:{uid:'office-A'}},employeeCenterAuthGeneration:0,isOfficeRole:()=>true,
  allEmployees:[],allNewHireIntakes:[],selectedSafetyRecordEmployee:null,db:{},
  document:{getElementById:()=>element},collection:()=>({}),query:()=>({}),orderBy:()=>({}),
  getDocs:async()=>{if(++reads===1)await gate;return snap;},activeEmployeeRecords:x=>x,activeNewHireIntakeRecords:x=>x,
  renderWorkforceOverview:()=>renders.push('overview'),renderWorkforceStatusDashboardEnhanced:()=>renders.push('status'),
  renderSafetyRecordEmployeeOptions:()=>renders.push('safety'),loadSafetyRecordSettings:async()=>{},loadSafetyRecordFieldForms:async()=>{},
  toast:()=>{},esc:x=>x,console:{error:(...x)=>errors.push(x),warn:(...x)=>errors.push(x)}});
 const declarations=['workforceOverviewLoadGeneration','workforceStatusLoadGeneration','safetyRecordCenterLoadGeneration'].map(n=>{
  const found=page.match(new RegExp('  let '+n+' = 0;'))?.[0];assert.ok(found);return found;
 }).join('\n');
 vm.runInContext(declarations+'\n'+body(name),c);
 return {c,release,renders,errors,element,snap,run:()=>c[name](true),get reads(){return reads;}};
}
for(const name of ['loadWorkforceOverview','loadWorkforceStatusDashboard','loadSafetyRecordCenter']) test(name+' cannot publish returned intake records after same-UID session replacement',async()=>{
 const x=fixture(name),pending=x.run();assert.ok(x.reads>=1);x.c.auth.currentUser={uid:'office-A'};x.release();await pending;
 assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.c.allEmployees.length,0);assert.equal(x.renders.length,0);
});
const names=['loadWorkforceOverview','loadWorkforceStatusDashboard','loadSafetyRecordCenter'];
for(const name of names){
 for(const change of ['logout','generation','role']) test(name+' suppresses stale '+change,async()=>{
  const x=fixture(name),pending=x.run();if(change==='logout'){x.c.currentUser=null;x.c.auth.currentUser=null;}
  if(change==='generation')++x.c.employeeCenterAuthGeneration;if(change==='role')x.c.isOfficeRole=()=>false;
  x.release();await pending;assert.equal(x.c.allNewHireIntakes.length,0);assert.equal(x.c.allEmployees.length,0);assert.equal(x.renders.length,0);
 });
 test(name+' refuses non-Office entry without loading UI',async()=>{
  const x=fixture(name);x.c.isOfficeRole=()=>false;await x.run();assert.equal(x.reads,0);assert.equal(x.element.innerHTML,'');
 });
 test(name+' current positive control',async()=>{
  const x=fixture(name);x.release();await x.run();assert.equal(x.c.allNewHireIntakes.length,1);assert.equal(x.c.allEmployees.length,1);assert.equal(x.renders.length,1);
 });
 test(name+' rejects stale error without further reads or error UI',async()=>{
  const x=fixture(name);let reject,reads=0;x.c.getDocs=()=>{reads++;return new Promise((_r,r)=>reject=r);};const pending=x.run(),before=x.element.innerHTML,startedReads=reads;
  x.c.auth.currentUser={uid:'office-A'};reject(new Error('synthetic-private'));await pending;assert.equal(reads,startedReads);assert.equal(x.element.innerHTML,before);assert.equal(x.errors.length,0);assert.equal(x.renders.length,0);
 });
 test(name+' newest invocation wins',async()=>{
  const x=fixture(name);let release;const gate=new Promise(r=>release=r);let calls=0;
  x.c.getDocs=async()=>{const first=++calls===1;if(first)await gate;return {docs:[{id:first?'old':'new',data:()=>({name:'Synthetic'})}]};};
  const old=x.run();await x.run();release();await old;assert.equal(x.c.allNewHireIntakes[0].id,'new');assert.equal(x.renders.length,1);
 });
}
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
function helperFixture(){
 const x=fixture('loadSafetyRecordCenter');x.release();
 Object.assign(x.c,{allProjects:[{id:'project-A',name:'A'}],DEFAULT_SAFETY_DOCUMENT_TYPES:['Base'],DEFAULT_SAFETY_TOPICS:['Topic'],
  safetyRecordDocumentTypes:[],safetyRecordTopics:[],allSafetyRecordFieldForms:[],
  doc:(_db,...path)=>path.join('/'),collection:(_db,...path)=>path.join('/'),collectionGroup:(_db,path)=>'group/'+path,
  query:x=>x,orderBy:()=>null,getDoc:async()=>({exists:()=>true,data:()=>({documentTypes:['Extra'],safetyTopics:['Custom']})}),
  safetyRecordDateValue:x=>x,canUseLegacyFieldForm:()=>true,renderSafetyRecordOptionMenus:()=>x.renders.push('options')});
 vm.runInContext(body('loadSafetyRecordSettings')+'\n'+body('loadSafetyRecordFieldForms'),x.c);
 return x;
}
for(const failure of [false,true]) test('actual settings helper suppresses stale completion; failure='+failure,async()=>{
 const x=helperFixture(),gate=deferred();x.c.getDoc=()=>gate.promise;const pending=x.c.loadSafetyRecordSettings(()=>x.c.currentUser!==null);
 x.c.currentUser=null;if(failure)gate.reject(new Error('private'));else gate.resolve({exists:()=>true,data:()=>({documentTypes:['Private']})});
 await pending;assert.equal(x.c.safetyRecordDocumentTypes.length,0);assert.equal(x.c.safetyRecordTopics.length,0);assert.equal(x.renders.length,0);assert.equal(x.errors.length,0);
});
test('actual field helper stale group denial cannot dispatch fallback reads',async()=>{
 const x=helperFixture(),gate=deferred(),paths=[];x.c.getDocs=path=>{paths.push(path);return gate.promise;};
 const pending=x.c.loadSafetyRecordFieldForms(()=>x.c.currentUser!==null);x.c.currentUser=null;gate.reject(new Error('private'));await pending;
 assert.deepEqual(paths,['group/fieldForms']);assert.equal(x.c.allSafetyRecordFieldForms.length,0);assert.equal(x.errors.length,0);
});
test('actual field helper stops during fallback project read and uses captured project list',async()=>{
 const x=helperFixture(),gate=deferred(),entered=deferred(),paths=[];
 x.c.getDocs=async path=>{paths.push(path);if(path==='group/fieldForms')throw new Error('group denied');entered.resolve();return gate.promise;};
 const pending=x.c.loadSafetyRecordFieldForms(()=>x.c.currentUser!==null);await entered.promise;
 x.c.allProjects=[{id:'project-B',name:'B'}];x.c.currentUser=null;gate.resolve({forEach:fn=>fn({id:'form',data:()=>({})})});await pending;
 assert.deepEqual(paths,['group/fieldForms','projects/project-A/fieldForms']);assert.equal(x.c.allSafetyRecordFieldForms.length,0);
});
test('actual helpers fail closed without a valid current predicate',async()=>{
 const x=helperFixture();let reads=0;x.c.getDocs=x.c.getDoc=async()=>{reads++;throw Error('must not run');};
 for(const guard of [undefined,true,()=>false]){await x.c.loadSafetyRecordSettings(guard);await x.c.loadSafetyRecordFieldForms(guard);}
 assert.equal(reads,0);assert.equal(x.renders.length,0);
});
test('current actual helper fallbacks preserve defaults and captured project records',async()=>{
 const x=helperFixture(),paths=[];x.c.getDoc=async()=>{throw Error('private detail');};
 x.c.getDocs=async path=>{paths.push(path);if(path==='group/fieldForms'){x.c.allProjects=[{id:'project-B'}];throw Error('private detail');}
  return {forEach:fn=>fn({id:'form',data:()=>({name:'Synthetic'})})};};
 await x.c.loadSafetyRecordSettings(()=>true);await x.c.loadSafetyRecordFieldForms(()=>true);
 assert.deepEqual([...x.c.safetyRecordDocumentTypes],['Base']);assert.equal(x.c.allSafetyRecordFieldForms[0].projectId,'project-A');
 assert.deepEqual(paths,['group/fieldForms','projects/project-A/fieldForms']);assert.ok(x.errors.every(args=>args.length===1&&!args[0].includes('private detail')));
});
test('actual center propagates stale account guard through delayed settings helper',async()=>{
 const x=helperFixture(),gate=deferred(),entered=deferred();x.c.getDoc=()=>{entered.resolve();return gate.promise;};
 x.c.getDocs=async path=>path==='group/fieldForms'?{docs:[]}:x.snap;
 const pending=x.run();await entered.promise;x.c.auth.currentUser={uid:'office-A'};gate.resolve({exists:()=>true,data:()=>({documentTypes:['Private']})});await pending;
 assert.equal(x.c.safetyRecordDocumentTypes.length,0);assert.equal(x.renders.length,0);
 assert.equal(x.c.allNewHireIntakes.length,1,'initial authorized cache assignment predates session change');
});
for(const name of names.slice(0,2)) for(const failure of [false,true]) test(name+' stops at second read; failure='+failure,async()=>{
 const x=fixture(name),gate=deferred(),entered=deferred();let reads=0;
 x.c.getDocs=async()=>{if(++reads===2){entered.resolve();return gate.promise;}return x.snap;};
 const pending=x.run();await entered.promise;const employees=x.c.allEmployees,intakes=x.c.allNewHireIntakes,before=x.element.innerHTML;
 x.c.auth.currentUser={uid:'office-A'};if(failure)gate.reject(Error('private'));else gate.resolve(x.snap);await pending;
 assert.equal(x.c.allEmployees,employees);assert.equal(x.c.allNewHireIntakes,intakes);assert.equal(x.renders.length,0);assert.equal(x.element.innerHTML,before);assert.equal(x.errors.length,0);
});
for(const phase of ['group','project']) test('actual center guards actual field helper at '+phase+' await',async()=>{
 const x=helperFixture(),gate=deferred(),entered=deferred(),paths=[];
 x.c.getDocs=async path=>{paths.push(path);if(path==='group/fieldForms'){
  if(phase==='group'){entered.resolve();return gate.promise;}throw Error('group denied');
 }if(String(path).startsWith('projects/')){entered.resolve();return gate.promise;}return x.snap;};
 const pending=x.run();await entered.promise;const before=x.renders.length;x.c.auth.currentUser={uid:'office-A'};
 if(phase==='group')gate.reject(Error('private'));else gate.resolve({forEach:fn=>fn({id:'form',data:()=>({})})});await pending;
 assert.equal(x.c.allSafetyRecordFieldForms.length,0);assert.equal(x.renders.length,before);
 assert.equal(paths.filter(p=>String(p).startsWith('projects/')).length,phase==='group'?0:1);
});
test('current actual center uses actual helper results',async()=>{
 const x=helperFixture();x.c.getDocs=async path=>path==='group/fieldForms'?{docs:[{id:'form',ref:{parent:{parent:{id:'project-A'}}},data:()=>({name:'Synthetic'})}]}:x.snap;
 await x.run();assert.deepEqual([...x.c.safetyRecordDocumentTypes],['Base','Extra']);assert.equal(x.c.allSafetyRecordFieldForms[0].projectId,'project-A');assert.deepEqual(x.renders,['options','safety']);
});
