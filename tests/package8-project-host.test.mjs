import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import vm from 'node:vm';
const project=fs.readFileSync(new URL('../projects.html',import.meta.url));
const blockFile=fs.readFileSync(new URL('../tools/package8-project-signoff-block-r01.txt',import.meta.url),'utf8');
const normalized=blockFile.replace(/\r\n/g,'\n').trimEnd();
const source=normalized.replace(/^  import .+;\r?\n/gm,'');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
class Element {
  constructor(tag){this.tag=tag;this.children=[];this.events={};this.isConnected=true;this.disabled=false;this.classList={contains:()=>true};}
  append(...nodes){this.children.push(...nodes);} replaceChildren(...nodes){this.children=nodes;}
  setAttribute(){} addEventListener(name,fn){this.events[name]=fn;}
}
function harness(){
  const parent=new Element('parent'),view=new Element('view'),windowEvents={},storage=new Map();let observer,options,stops=0,ids=0,stores=0;
  const auth={currentUser:{uid:'synthetic-owner'}},app={options:{projectId:'pal-safety-hub-staging'}};
  const bindings={getFunctions:()=>{},httpsCallable:()=>{},authListener:()=>{}};
  const globals={PAL_IS_STAGING:true,document:{body:new Element('body'),getElementById:id=>id==='tab-field-forms'?parent:id==='view-detail'?view:null,createElement:tag=>new Element(tag)},
    window:{addEventListener:(n,fn)=>windowEvents[n]=fn,get sessionStorage(){stores++;return storage;}},
    MutationObserver:class{constructor(fn){observer=fn;}observe(){}},
    linkedHistoryApp:app,auth,currentUser:{uid:'synthetic-owner'},currentProject:{id:'project-1'},employeeCenterAuthGeneration:3,projectFieldFormsLoadGeneration:4,
    currentProjectFieldForms:[{id:'signed-original',formKey:'daily-safety-meeting',documentData:{signed:true}},{id:'unsigned',formKey:'daily-safety-meeting',documentData:{}},
      {id:'r_'+'a'.repeat(64),formKey:'daily-safety-meeting',documentData:{signed:true}},{id:'payroll',formKey:'payroll',documentData:{signed:true}}],
    canUseLegacyFieldForm:r=>r.id!=='private',dailySafetyRequiresRevision:d=>d.signed===true,
    onAuthStateChanged:bindings.authListener,linkedHistoryGetFunctions:bindings.getFunctions,linkedHistoryCallable:bindings.httpsCallable,
    crypto:{randomUUID:()=>`synthetic-operation-${++ids}`},createDailySafetySignoffRecoveryStore:({storage:s})=>{assert.equal(s,storage);return {read(){},reserve(){}};},
    createDailySafetyRevisionRecoveryStore:({storage:s})=>{assert.equal(s,storage);return {read(){},reserve(){}};},
    createDailySafetyProjectPanel:v=>{options=v;return {close:()=>{stops++;return true;}}}};
  const run=()=>vm.runInNewContext(source.replace('PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = false','PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = true'),globals);
  return {globals,parent,view,run,options:()=>options,changed:()=>observer(),windowEvents,stops:()=>stops,ids:()=>ids,stores:()=>stores,bindings,app,auth};
}
test('inactive exact app block has no DOM, observer, storage, binding or request side effects',()=>{
  const trap=new Proxy({},{get(){throw Error('disabled side effect');}});
  vm.runInNewContext(source,{PAL_IS_STAGING:true,document:trap,window:trap,MutationObserver:trap,createDailySafetyProjectPanel:trap,createDailySafetySignoffRecoveryStore:trap,createDailySafetyRevisionRecoveryStore:trap});
  assert.match(source,/PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = false/);
});
test('prepared host reuses exact app/Auth ports, explicit eligible original selection and fresh keys, then retires on context change',()=>{
  const h=harness();h.run();assert.equal(h.options(),undefined);assert.equal(h.stores(),0);assert.equal(h.ids(),0);
  h.parent.children[0].events.click();const v=h.options();assert.equal(v.app,h.app);assert.equal(v.auth,h.auth);
  assert.equal(v.getFunctions,h.bindings.getFunctions);assert.equal(v.httpsCallable,h.bindings.httpsCallable);assert.equal(v.onAuthStateChanged,h.bindings.authListener);
  assert.equal(h.stores(),1);assert.deepEqual(JSON.parse(JSON.stringify(v.readOriginals())),[{id:'signed-original',label:'signed-original'}]);
  assert.equal(typeof v.authoringRecoveryStore.read,'function');assert.equal(typeof v.authoringRecoveryStore.reserve,'function');
  const before=v.readContext();const keys=v.readOperationIds('revision');assert.notEqual(keys.correlationId,keys.idempotencyKey);assert.equal(h.ids(),2);
  assert.throws(()=>v.readOperationIds('replay'));let notices=0;const stop=v.subscribeContext(()=>notices++);
  h.globals.currentProject={id:'project-1'};assert.ok(v.readContext().projectGeneration>before.projectGeneration);h.changed();
  assert.equal(notices,1);assert.equal(h.stops(),1);assert.equal(h.parent.children[1].hidden,true);assert.equal(stop(),true);
  h.parent.children[0].events.click();h.windowEvents.pagehide();assert.equal(h.stops(),2);assert.equal(h.ids(),2);
});
test('owned inactive block stays isolated from the clean base and preserved dirty baseline',()=>{
  // Works from either the preserved local checkout or a clean scoped commit.
  // Raw byte equality to the local before-file is recorded separately, not a
  // dependency on an untracked private output file in this committed test.
  const text=project.toString('utf8').replace(/\r\n/g,'\n'),added=normalized+'\n\n';
  const start=text.indexOf(added);assert.ok(start>=0);assert.equal(text.indexOf(added,start+1),-1);
  const outside=text.slice(0,start)+text.slice(start+added.length);
  assert.ok(['e46223c163fb7695ab496dda2e8b27a70e6d36d400ffbcbe6aa538d8db797a5c',
    'c4a6ab119712cc0ecf84f6919cdc2eb8d534caaec18b53ea9bc26924a68c5ea8'].includes(hash(outside)));
  assert.ok(text.slice(start+added.length).startsWith('  // Enter key shortcuts\n'));
});
