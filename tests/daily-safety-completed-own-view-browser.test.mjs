import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/daily-safety-completed-own-view.js',import.meta.url),'utf8');
const create=new Function(source.replace(/export (const|function) /g,'$1 ')+';return createDailySafetyCompletedOwnView;')();
const selection={projectId:'project-1',revisionId:'r_'+'a'.repeat(64),expectedRevisionFingerprint:'b'.repeat(64),slotId:'supervisor'};
function harness(){let changed,display=null,mode='enabled',responseOverride=null,descriptorOverride,reads=0,binds=0;
  const calls=[],auth={currentUser:{uid:'user-1'}},descriptor={schemaVersion:'daily-safety-signoff-pending-v1',kind:'completion',actorUid:'user-1',
    projectId:selection.projectId,revisionId:selection.revisionId,expectedRevisionFingerprint:selection.expectedRevisionFingerprint,correlationId:'correlation-0001',idempotencyKey:'idempotency-0001'};
  const response=()=>({data:{status:'completed-own-revision',projectId:selection.projectId,revisionId:selection.revisionId,revisionFingerprint:selection.expectedRevisionFingerprint,slotId:'supervisor',formKey:'daily-safety-meeting',documentData:{notes:'Completed content',signIns:[]},completion:{status:'revision-completed',completionId:'c'.repeat(64),revisionId:selection.revisionId,correlationId:descriptor.correlationId}}});
  const options={app:{options:{projectId:'pal-safety-hub-staging'}},auth,onAuthStateChanged:(_a,fn)=>{binds++;changed=fn;fn(auth.currentUser);return ()=>true;},
    getFunctions:()=>({}),httpsCallable:(_f,name)=>async body=>{calls.push({name,body});return responseOverride?responseOverride():response();},readActivationMode:()=>mode,
    recoveryStore:{read:(scope,kind)=>{reads++;assert.equal(kind,'completion');assert.equal(scope.actorUid,auth.currentUser.uid);return descriptorOverride===undefined?descriptor:descriptorOverride;},reserve:()=>{throw Error('no write');}},
    view:{clear:guard=>{if(!guard())return false;display=null;return true;},render:(v,guard)=>{if(!guard())return false;display=v;return true;}}};
  return {options,calls,descriptor,response,reads:()=>reads,binds:()=>binds,display:()=>display,mode:v=>mode=v,descriptorValue:v=>descriptorOverride=v,responseValue:fn=>responseOverride=fn,
    authChange:uid=>{auth.currentUser={uid};changed(auth.currentUser);}};
}
test('explicit own-completed view uses only saved locator and fixed readonly callable',async()=>{
  const h=harness(),w=create(h.options);assert.equal(w.selectRevision(selection),true);assert.equal(h.calls.length,0);assert.equal(h.reads(),0);
  const r=await w.open();assert.equal(r.status,'completed-own-revision');assert.ok(Object.isFrozen(r.documentData));assert.ok(Object.isFrozen(r.completion));
  assert.deepEqual(h.calls,[{name:'getMyCompletedDailySafetyRevisionV1',body:{...selection,correlationId:h.descriptor.correlationId,idempotencyKey:h.descriptor.idempotencyKey}}]);assert.equal(h.display(),r);w.close();assert.equal(h.display(),null);
});
test('no completion locator and mismatched locator never dispatch or expose old content',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);await w.open();h.descriptorValue(null);
  assert.equal((await w.open()).status,'needs-completion-confirmation');assert.equal(h.display(),null);
  for(const d of [{...h.descriptor,actorUid:'other'},{...h.descriptor,expectedRevisionFingerprint:'d'.repeat(64)},{...h.descriptor,kind:'signature'}]){h.descriptorValue(d);assert.equal((await w.open()).status,'denied');}
  assert.equal(h.calls.length,1);w.close();
});
test('Auth refresh, revision switch and activation closure reject late responses',async()=>{
  for(const transition of ['auth','selection','activation']){
    const h=harness(),w=create(h.options);w.selectRevision(selection);let resolve;h.responseValue(()=>new Promise(r=>resolve=r));const pending=w.open();
    if(transition==='auth')h.authChange('user-1');else if(transition==='selection')w.selectRevision({...selection,revisionId:'r_'+'e'.repeat(64)});else{h.mode('disabled');w.activationChanged();}
    resolve(h.response());assert.equal((await pending).status,'ignored');assert.equal(h.display(),null);w.close();
  }
});
test('receipt association, extra fields and oversized projection reject before render',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);
  for(const mutate of [r=>r.data.completion.correlationId='other-correlation',r=>r.data.revisionFingerprint='d'.repeat(64),r=>r.data.extra='private',r=>r.data.documentData.notes='x'.repeat(400001),r=>r.data.documentData.supervisor_signature='retained signature',r=>r.data.documentData.signIns=[{signature:'old proof'}],r=>r.data.documentData=null]){
    h.responseValue(()=>{const r=h.response();mutate(r);return r;});assert.equal((await w.open()).status,'denied');assert.equal(h.display(),null);
  }w.close();
});
test('accessor payload never executes; failed clearing retains view ownership',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);let touched=false;
  h.responseValue(()=>{const r=h.response();Object.defineProperty(r.data.documentData,'notes',{enumerable:true,get(){touched=true;return 'bad';}});return r;});
  assert.equal((await w.open()).status,'denied');assert.equal(touched,false);
  // Captured view function can signal a cleanup failure, without changing API.
  w.close();const k=harness();k.options.view.clear=()=>false;const held=create(k.options);assert.equal(held.selectRevision(selection),false);assert.equal(held.close(),false);assert.throws(()=>create(k.options));
});
test('disabled mode never binds Auth, storage or transport; attendee selection is unavailable',()=>{
  const h=harness();h.mode('disabled');assert.throws(()=>create(h.options));assert.equal(h.binds(),0);assert.equal(h.reads(),0);assert.equal(h.calls.length,0);
  const k=harness(),w=create(k.options);assert.equal(w.selectRevision({...selection,slotId:'attendee:0'}),false);assert.equal(k.calls.length,0);w.close();
});
test('busy open prevents duplicate read and storage failure clears prior display',async()=>{
  const h=harness(),w=create(h.options);w.selectRevision(selection);let resolve;h.responseValue(()=>new Promise(r=>resolve=r));const first=w.open();
  assert.equal((await w.open()).status,'busy');resolve(h.response());await first;assert.equal(h.calls.length,1);w.close();
  const k=harness();k.options.recoveryStore.read=()=>{throw Error('storage');};const other=create(k.options);other.selectRevision(selection);assert.equal((await other.open()).status,'denied');assert.equal(k.display(),null);assert.equal(k.calls.length,0);other.close();
});
