// Saved-page source candidate with memory DOM/Auth/Firestore ports only.
// No active page write, Firebase SDK, browser, native listener or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {prepareProjectNavigationCandidate} from '../tools/package10-project-navigation-candidate.mjs';
const original=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const prepared=prepareProjectNavigationCandidate(original);
const slice=(source,start,end)=>{const a=source.indexOf(start),b=source.indexOf(end,a+start.length);assert.ok(a>=0&&b>a);return source.slice(a,b);};
const snap=(data,exists=true)=>({exists:()=>exists,data:()=>data});
function fixture(source=prepared.source){
  const c=vm.createContext({URL,console});
  vm.runInContext(`window=globalThis;location={href:'https://example.invalid/projects.html'};history={replaceState(){}};localStorage={setItem(){}};
    currentProject=null;currentProjectDoc=null;unsubProjectDetail=null;requestedProjectId=null;activeProjectRecordBrowserMonths={};
    linkedFieldHistoryPage=null;ordinaryFieldHistory=null;currentUser={uid:'actor-A'};auth={currentUser};employeeCenterAuthGeneration=0;
    nodes=new Map();document={activeElement:null,getElementById(id){if(!nodes.has(id))nodes.set(id,{dataset:{},classList:{contains(){return false;}}});return nodes.get(id);}};
    calls=[];views=[];toasts=[];reads=[];listeners=[];stops=[];employees=[];tickets=[];office=false;registrationHook=null;
    closeProtectedPayrollReview=()=>{};canUserAccessProject=data=>data.allowed!==false;toast=message=>toasts.push(message);
    updateProjectFieldFormSummary=()=>{};showView=name=>views.push(name);closeProjectSectionWindow=()=>{};esc=v=>v;capitalize=v=>v;
    db={};doc=(_db,_collection,id)=>id;getDoc=id=>new Promise((resolve,reject)=>reads.push({id,resolve,reject}));
    onSnapshot=(id,next,error)=>{const row={id,next,error};listeners.push(row);registrationHook?.(row);return ()=>stops.push(id);};
    updateProjectSummary=data=>calls.push(['summary',data.name]);loadProjectDocs=id=>calls.push(['docs',id]);
    loadProjectPhotos=id=>calls.push(['photos',id]);loadProjectReports=id=>calls.push(['reports',id]);
    loadProjectFieldForms=id=>calls.push(['forms',id]);loadProjectForemen=data=>calls.push(['foremen',data.name]);
    isOfficeRole=()=>office;loadEmployees=()=>new Promise(resolve=>employees.push({resolve}));
    syncSignedTicketRequestsForProject=async(id,data)=>tickets.push([id,data.name]);
    renderProjectTicketsTab=()=>{};renderProjectWarehouseTab=()=>{};`,c);
  const start=source.includes('  let projectDetailNavigationGeneration')?'  let projectDetailNavigationGeneration':'  async function openProject';
  vm.runInContext(slice(source,start,'  async function saveProjectNotes() {')+
    slice(source,'  function backToProjects() {','  function updateProjectSummary(data) {'),c);
  return c;
}
async function open(c,id){const promise=c.openProject(id,{name:id});c.reads.at(-1).resolve(snap({name:id}));assert.equal(await promise,true);return c.listeners.at(-1);}
function childLoaders(source=prepared.source){
  const c=fixture(source);
  vm.runInContext(`currentProjectDocs=[];currentProjectPhotos=[];currentProjectReports=[];currentProjectFieldForms=[];
    projectFieldFormsLoadGeneration=0;renders=[];writes=[];safety=[];query=ref=>ref;collection=(_db,_kind,id,kind)=>({id,kind});orderBy=()=>({});
    getDocs=ref=>new Promise((resolve,reject)=>reads.push({...ref,resolve,reject}));
    renderProjectDocsList=()=>renders.push(['docs',currentProjectDocs]);renderProjectPhotosList=()=>renders.push(['photos',currentProjectPhotos]);
    renderProjectReportsList=()=>renders.push(['reports',currentProjectReports]);renderProjectFieldFormsList=()=>renders.push(['forms',currentProjectFieldForms]);
    renderDailyReportDashboard=rows=>renders.push(['dashboard',rows]);updateDoc=async(id,body)=>writes.push({id,body});
    canUseLegacyFieldForm=()=>true;syncSignedSafetyRequestsForForms=async(id,forms,current)=>{if(current())safety.push({id,forms});};
    updateProjectSafetyQuickCounts=()=>{};console={warn(){},error(){}};`,c);
  for(const [start,end] of [
    ['  async function loadProjectDocs(projectId) {','  function renderProjectDocsList() {'],
    ['  async function loadProjectPhotos(projectId) {','  function renderProjectPhotosList() {'],
    ['  async function loadProjectReports(projectId) {','  function renderProjectReportsList() {'],
    ['  async function loadProjectFieldForms(projectId = currentProject?.id) {','  function prettyFieldLabel(key) {']])vm.runInContext(slice(source,start,end),c);
  c.currentProject={id:'A'};c.currentProjectDoc={reportCount:0};return c;
}
const rows=(name='record')=>({forEach:fn=>fn({id:name,data:()=>({name})})});

test('candidate binds each open to its own navigation/account epoch instead of replacing the newer subscription',async()=>{
  // Actual baseline defect: late A installs after B and unsubscribes B.
  const baseline=fixture(original),a=baseline.openProject('A',{name:'A'}),b=baseline.openProject('B',{name:'B'});
  baseline.reads[1].resolve(snap({name:'B'}));await b;baseline.reads[0].resolve(snap({name:'A'}));await a;
  assert.deepEqual(Array.from(baseline.listeners,x=>x.id),['B','A']);assert.deepEqual(Array.from(baseline.stops),['B']);
  for(const outcome of ['success','failure','missing','denied']){
    const c=fixture(),old=c.openProject('A',{name:'A'});await open(c,'B');const calls=c.calls.length;
    if(outcome==='failure')c.reads[0].reject(Error('PRIVATE old read'));
    else c.reads[0].resolve(snap({name:'A',allowed:outcome!=='denied'},outcome!=='missing'));
    assert.equal(await old,false);assert.equal(c.currentProject.id,'B');assert.equal(c.currentProjectDoc.name,'B');
    assert.deepEqual(Array.from(c.listeners,x=>x.id),['B']);assert.equal(c.stops.length,0);assert.equal(c.calls.length,calls);
  }
  for(const transition of ['back','account','same-uid-auth-epoch','project-ABA']){
    const c=fixture(),old=c.openProject('A',{name:'old-A'});
    if(transition==='back')c.backToProjects();
    if(transition==='account'){c.auth.currentUser={uid:'actor-B'};c.currentUser=c.auth.currentUser;}
    if(transition==='same-uid-auth-epoch')c.employeeCenterAuthGeneration++;
    if(transition==='project-ABA'){await open(c,'B');await open(c,'A');}
    const n=c.listeners.length,stops=c.stops.length;c.reads[0].resolve(snap({name:'old-A'}));
    assert.equal(await old,false);assert.equal(c.listeners.length,n);assert.equal(c.stops.length,stops);
  }
});

test('late snapshots, listener errors and delayed employee awaits cannot act for a retired project',async()=>{
  const c=fixture(),old=await open(c,'A');await open(c,'B');await open(c,'A');const calls=c.calls.length;
  await old.next(snap({name:'stale-A',allowed:false}));old.error(Error('PRIVATE old listener'));
  assert.equal(c.currentProject.id,'A');assert.equal(c.currentProjectDoc.name,'A');assert.equal(c.calls.length,calls);
  assert.equal(c.toasts.length,0);
  const current=c.listeners.at(-1);await current.next(snap({name:'current',id:'injected-id'}));assert.equal(c.currentProject.id,'A');
  c.office=true;const pending=current.next(snap({name:'delayed-A'}));assert.equal(c.employees.length,1);
  c.office=false;await open(c,'B');const tickets=c.tickets.length;c.employees[0].resolve();await pending;
  assert.equal(c.tickets.length,tickets);assert.equal(c.currentProject.id,'B');
  c.employeeCenterAuthGeneration++;const before=c.calls.length;await c.listeners.at(-1).next(snap({name:'obsolete-auth'}));
  assert.equal(c.calls.length,before);
});

test('current revocation/error and synchronous registration retirement close only the owned listener; source stays inactive',async()=>{
  for(const outcome of ['denied','missing','error']){
    const c=fixture(),listener=await open(c,'A');
    if(outcome==='error')listener.error(Error('PRIVATE current listener'));
    else await listener.next(snap({name:'A',allowed:outcome!=='denied'},outcome!=='missing'));
    assert.equal(c.currentProject,null);assert.deepEqual(Array.from(c.stops),['A']);
    assert.equal(c.views.at(-1),'view-projects');assert.equal(JSON.stringify(c.toasts).includes('PRIVATE'),false);
  }
  const c=fixture();c.registrationHook=()=>c.backToProjects();const run=c.openProject('A',{name:'A'});
  c.reads[0].resolve(snap({name:'A'}));assert.equal(await run,false);assert.equal(c.unsubProjectDetail,null);
  assert.deepEqual(Array.from(c.stops),['A']);
  assert.equal(prepared.manifest.integrated,false);assert.equal(prepared.manifest.nativeExecution,false);
  assert.throws(()=>prepareProjectNavigationCandidate(original+' '),/SOURCE_MISMATCH/);
  assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../projects.html',import.meta.url))).digest('hex'),prepared.manifest.inputSha256);
});

test('document and photo loaders preserve newest request and reject obsolete navigation or account publications',async()=>{
  for(const [method,cache,property] of [['loadProjectDocs','currentProjectDocs','documents'],['loadProjectPhotos','currentProjectPhotos','photos']]){
    const c=childLoaders(),old=c[method]('A'),fresh=c[method]('A');
    c.reads[1].resolve(snap({[property]:[{id:'new'}]}));await fresh;
    c.reads[0].resolve(snap({[property]:[{id:'old'}]}));await old;
    assert.equal(c[cache][0].id,'new');assert.equal(c.renders.length,1);
    for(const transition of ['other-project','navigation-ABA','auth-epoch','live-account']){
      const f=childLoaders(),pending=f[method]('A');
      if(transition==='other-project')f.currentProject={id:'B'};
      if(transition==='navigation-ABA'){f.backToProjects();f.currentProject={id:'A'};}
      if(transition==='auth-epoch')f.employeeCenterAuthGeneration++;
      if(transition==='live-account')f.auth.currentUser={uid:'B'};
      f.reads[0].resolve(snap({[property]:[{id:'private-old'}]}));await pending;
      assert.equal(f[cache].length,0);assert.equal(f.renders.length,0);
    }
    const failed=childLoaders(),run=failed[method]('A');failed.reads[0].reject(Error('PRIVATE'));
    await run;assert.equal(failed[cache].length,0);assert.ok([...failed.nodes.values()].some(n=>n.textContent?.startsWith('Could not load')));
  }
});

test('stale report reads cannot publish another project or dispatch the existing report-count write',async()=>{
  const baseline=childLoaders(original),legacy=baseline.loadProjectReports('A');baseline.currentProject={id:'B'};
  baseline.reads[0].resolve(rows('old-A'));await legacy;assert.equal(baseline.writes.length,1);assert.equal(baseline.currentProjectReports[0].name,'old-A');
  for(const transition of ['other-project','navigation-ABA','auth-epoch','live-account']){
    const c=childLoaders(),pending=c.loadProjectReports('A');
    if(transition==='other-project')c.currentProject={id:'B'};
    if(transition==='navigation-ABA'){c.backToProjects();c.currentProject={id:'A'};}
    if(transition==='auth-epoch')c.employeeCenterAuthGeneration++;
    if(transition==='live-account')c.auth.currentUser={uid:'B'};
    c.reads[0].resolve(rows('old-A'));await pending;
    assert.equal(c.writes.length,0);assert.equal(c.renders.length,0);assert.equal(c.currentProjectReports.length,0);
  }
  const c=childLoaders(),old=c.loadProjectReports('A'),fresh=c.loadProjectReports('A');
  c.reads[1].resolve(rows('new'));await fresh;c.reads[0].reject(Error('PRIVATE old read'));await old;
  assert.equal(c.currentProjectReports[0].name,'new');assert.equal(c.writes.length,1);assert.equal(c.writes[0].id,'A');
  const failed=c.loadProjectReports('A');c.reads[2].reject(Error('PRIVATE current read'));await failed;
  assert.equal(c.currentProjectReports.length,0);assert.equal(c.nodes.get('reports-list').dataset.reportMap,'[]');assert.equal(c.writes.length,1);
});

test('field-form reads cannot regain validity after project ABA before a new form load has started',async()=>{
  for(const source of [original,prepared.source]){
    const c=childLoaders(source),old=c.loadProjectFieldForms('A');c.backToProjects();c.currentProject={id:'A'};
    c.reads[0].resolve(rows('old-A'));await old;
    assert.equal(c.currentProjectFieldForms.length,source===original?1:0);
    assert.equal(c.safety.length,source===original?1:0);
  }
  const c=childLoaders(),current=c.loadProjectFieldForms('A');c.reads[0].resolve(rows('fresh'));await current;
  assert.equal(c.currentProjectFieldForms[0].id,'fresh');assert.equal(c.safety.length,1);
});
