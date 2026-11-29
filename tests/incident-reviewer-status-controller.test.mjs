// Actual unwired controller with in-memory ports; no browser or external SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/incident-reviewer-status-controller.js',import.meta.url),'utf8');
const create=new Function(source.replace('export function','function')+';return createIncidentReviewerStatusController;')();
const request={projectId:'project-1',submissionId:'s_'+'1'.repeat(64),reviewerUid:'reviewer-1',correlationId:'correlation-123'};
function fixture(){
  let current={actorUid:'admin-1',projectId:'project-1'},mode='enabled',view=null,provider=async r=>({data:{state:'active',version:1,correlationId:r.correlationId}});
  let clearHook=null,contextHook=null,renderHook=null;const calls=[];
  const options={lookupStatus:async r=>{calls.push(r);return provider(r);},getContext:()=>{contextHook?.();return current;},readActivationMode:()=>mode,
    render:r=>{view=r;renderHook?.();},clear:()=>{view=null;clearHook?.();}};
  const controller=create(options);
  return {controller,calls,view:()=>view,context:v=>{current=v;},mode:v=>{mode=v;},provider:v=>{provider=v;},
    onClear:v=>{clearHook=v;},onContext:v=>{contextHook=v;},onRender:v=>{renderHook=v;}};
}
test('assignment controller renders only strict minimal server metadata and rejects extra authority or malformed responses',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal((await f.controller.load(request)).status,'loaded');
  assert.ok(Object.isFrozen(f.view()));assert.deepEqual(Object.keys(f.view()),['state','version','correlationId']);
  assert.deepEqual(f.calls,[request]);assert.ok(Object.isFrozen(f.calls[0]));
  for(const patch of [{payload:'private'},{actorUid:'forged'},{expectedVersion:0},{state:'active'}]){
    const count=f.calls.length;assert.equal((await f.controller.load({...request,...patch})).status,'denied');assert.equal(f.calls.length,count);assert.equal(f.view(),null);
  }
  for(const value of [{state:'absent',version:1,correlationId:request.correlationId},{state:'active',version:0,correlationId:request.correlationId},
    {state:'revoked',version:-1,correlationId:request.correlationId},{state:'unknown',version:1,correlationId:request.correlationId},
    {state:'active',version:1,correlationId:'other-correlation'},{state:'active',version:1,correlationId:request.correlationId,payload:'private'}]){
    f.provider(async()=>({data:value}));assert.equal((await f.controller.load(request)).status,'denied');assert.equal(f.view(),null);
  }
  let getters=0;const trap={};Object.defineProperty(trap,'data',{enumerable:true,get(){getters++;throw Error('private');}});
  f.provider(async()=>trap);assert.equal((await f.controller.load(request)).status,'denied');assert.equal(getters,0);
});
test('assignment controller obsolete success and failure preserve a newer account/project view without retry',async()=>{
  for(const failure of [false,true]){
    const f=fixture();let resolve,reject;f.provider(()=>new Promise((yes,no)=>{resolve=yes;reject=no;}));
    const old=f.controller.load(request);f.controller.reset();f.context({actorUid:'admin-2',projectId:'project-2'});
    f.provider(async r=>({data:{state:'revoked',version:2,correlationId:r.correlationId}}));
    assert.equal((await f.controller.load({...request,projectId:'project-2'})).status,'loaded');const current=f.view();
    if(failure)reject(Error('sensitive token/path'));else resolve({data:{state:'active',version:1,correlationId:request.correlationId}});
    assert.deepEqual(await old,{status:'ignored'});assert.equal(f.view(),current);assert.equal(f.calls.length,2);
  }
});
test('assignment controller reset/context signout or activation removal before dispatch denies stale work',async()=>{
  for(const stage of ['clear','context','mode-in-context','signout']){
    const f=fixture();
    if(stage==='clear')f.onClear(()=>{f.onClear(null);f.controller.reset();});
    if(stage==='context')f.onContext(()=>{f.onContext(null);f.controller.reset();});
    if(stage==='mode-in-context')f.onContext(()=>{f.onContext(null);f.mode('disabled');});
    if(stage==='signout')f.context(null);
    const result=await f.controller.load(request);assert.ok(['ignored','denied'].includes(result.status));assert.equal(f.calls.length,0);assert.equal(f.view(),null);
  }
});
test('assignment controller post-response and post-render session changes never report loaded or retain stale metadata',async()=>{
  for(const stage of ['reply-account','render-account','render-signout','render-mode','render-reset']){
    const f=fixture();
    if(stage==='reply-account')f.provider(async r=>{f.context({actorUid:'admin-2',projectId:'project-1'});return {data:{state:'active',version:1,correlationId:r.correlationId}};});
    else f.onRender(()=>{
      if(stage==='render-account')f.context({actorUid:'admin-2',projectId:'project-1'});
      if(stage==='render-signout')f.context(null);
      if(stage==='render-mode')f.mode('disabled');
      if(stage==='render-reset')f.controller.reset();
    });
    const result=await f.controller.load(request);assert.ok(['ignored','denied'].includes(result.status));assert.equal(f.view(),null);assert.equal(f.calls.length,1);
  }
});
test('assignment controller provider failure is fixed/empty and never invokes mutation or retries',async()=>{
  const f=fixture();f.provider(async()=>{throw Error('sensitive token/path');});
  assert.deepEqual(await f.controller.load(request),{status:'denied'});assert.equal(f.view(),null);assert.equal(f.calls.length,1);
  assert.doesNotMatch(source,/changeReviewer|httpsCallable|localStorage|sessionStorage|fetch\(|innerHTML|setTimeout|setInterval/);
});
test('assignment lookup stays unwired with fixed server CSPRNG and existing private candidate audit namespace',()=>{
  for(const name of ['functions/index.js','functions-employee-link/index.js','functions/linked-field-callable-candidate.js']){
    const entry=fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
    assert.doesNotMatch(entry,/createIncidentReviewerStatus|incident-reviewer-status-session|getIncidentReviewerStatus/);
  }
  const session=fs.readFileSync(new URL('../functions/incident-reviewer-status-session.js',import.meta.url),'utf8');
  assert.match(session,/newAuditId:\(\)=>randomBytes\(32\)\.toString\('hex'\)/);
  assert.ok(session.indexOf('requireEmployeeLinkActivation(v.readActivationMode())')<session.indexOf("own(request,'data')"));
  const rules=fs.readFileSync(new URL('../firestore.linked-field.candidate.rules',import.meta.url),'utf8');
  assert.match(rules,/match \/incidentReviewerAudits\/\{document=\*\*\} \{ allow read, write: if false; \}/);
  const manifest=JSON.parse(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json',import.meta.url),'utf8'));
  assert.ok(!manifest.files.some(row=>row.source==='functions/incident-reviewer-status-session.js'));
});
