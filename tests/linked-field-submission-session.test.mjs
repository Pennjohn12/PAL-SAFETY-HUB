// Actual local writer/session/policy composition with SDK-shaped model ports.
// No external SDK, emulator, network, real token verification or datastore.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionSession:create}=require('../functions/linked-field-submission-session');
const {createLinkedFieldSessionService}=require('../functions/linked-field-session-service');
const {createLinkedFieldSubmissionCallableCandidate,createLinkedFieldCallableCandidate}=require('../functions/linked-field-callable-candidate');
const formCatalog=require('../functions/linked-field-form-catalog.json');
const {snapshotLinkedFieldAuth:ah,snapshotLinkedFieldEmployee:eh}=require('../functions/linked-field-snapshot-providers');
const copy=structuredClone;
const deny=e=>e.code==='permission-denied'&&e.message==='Employee-link action denied.';

test('submission activation withdrawn during live authorization aborts staged writes and fixed output',async()=>{
  for(const changed of ['disabled','hold','unknown']){
    const f=fixture();let mode='enabled';f.authHook(()=>{mode=changed;});
    await assert.rejects(f.make({readActivationMode:()=>mode}).submit(f.request),deny);
    assert.equal(f.counts().writes,0);assert.equal(f.rows().length,0);assert.equal(f.counts().attempts,1);
  }
});

test('submission rechecks activation before every retry rather than trusting initial enabled state',async()=>{
  const f=fixture();let mode='enabled';f.retry(()=>{mode='disabled';});
  await assert.rejects(f.make({readActivationMode:()=>mode}).submit(f.request),deny);
  assert.equal(f.counts().attempts,2);assert.equal(f.counts().authReads,2);assert.equal(f.counts().writes,0);assert.equal(f.rows().length,0);
});

test('completed replay and read-only confirmation cannot return success after activation loss during authorization',async()=>{
  for(const method of ['submit','reconcile']){
    const f=fixture();await f.make().submit(f.request);const before=copy(f.rows());let mode='enabled';
    f.authHook(()=>{mode='disabled';});
    await assert.rejects(f.make({readActivationMode:()=>mode})[method](f.request),deny);
    assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
  }
});
function fixture(intent='draft'){
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const auth={uid:'auth-1',email:'employee@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString()};
  const employee={id:'employee-1',emailCanonical:auth.email,identityVersion:1};
  const link={authUid:auth.uid,authEmailCanonical:auth.email,employeeId:employee.id,intakeId:'',state:'active',version:3,
    authSnapshotHash:ah(auth),employeeSnapshotHash:eh(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:3};
  const docs=new Map([['users/auth-1',{uid:auth.uid,email:auth.email,accountState:'active',disabled:false}],
    ['employeeIdentityLinks/auth-1',link],['employees/employee-1',employee],
    ['employeeIdentityClaims/employee-1',Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]]))],
    ['projects/project-1',{status:'active',memberUids:['auth-1'],foremanUids:[]}]]);
  let clock=1000,attempts=0,writes=0,authReads=0,revision=0,retry=null,authHook=null;
  const stamp=value=>{const row=copy(value);if(value.createdAt instanceof FieldValue)row.createdAt={seconds:1000,nanoseconds:123000};return row;};
  const db={doc:path=>({path}),collection:name=>({where:(field,operator,value)=>({limit:cap=>({name,field,operator,value,cap})})}),
    runTransaction:async(fn,options)=>{
      assert.deepEqual(options,{maxAttempts:3});
      for(let i=0;i<3;i++){
        attempts++;let writing=false;const staged=[];
        const result=await fn({get:async ref=>{
          assert.equal(writing,false,'transaction authorization/receipt reads precede writes');
          if(ref.path){const value=docs.get(ref.path);return {exists:docs.has(ref.path),data:()=>{
            const row=copy(value);if(value.createdAt)row.createdAt=new Timestamp(value.createdAt.seconds,value.createdAt.nanoseconds);return row;}};}
          assert.equal(ref.operator,'==');assert.equal(ref.cap,2);
          return {size:[...docs].filter(([p,r])=>p.startsWith(ref.name+'/')&&r[ref.field]===ref.value).slice(0,2).length};
        },create:(ref,value)=>{writing=true;staged.push([ref.path,stamp(value)]);}});
        if(retry){const hook=retry;retry=null;hook();continue;}
        assert.ok(staged.every(([p])=>!docs.has(p)));for(const [p,r] of staged){docs.set(p,r);writes++;}revision++;return result;
      }throw Error('model retry bound');
    }};
  const options={db,authApi:{getUser:async uid=>{assert.equal(uid,auth.uid);authReads++;if(authHook)authHook();return copy(auth);}},
    Timestamp,FieldValue,now:()=>clock,readActivationMode:()=> 'enabled',intent};
  const request={auth:{uid:'auth-1',token:{email:auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}},
    data:{projectId:'project-1',formType:intent==='incident-report'?'incident-report':'harness-checklist',
      boundedFormPayload:intent==='incident-report'?{incident_description:'Synthetic report'}:{manufacturer_name:'Synthetic'},
      correlationId:'session-correlation',idempotencyKey:'session-submission-key'}};
  const rows=()=>[...docs].filter(([p])=>p.startsWith('employeeFieldSubmission')||p.includes('/fieldForms/'));
  return {options,request,auth,docs,rows,make:patch=>create({...options,...patch}),
    clock:v=>{clock=v;},retry:fn=>{retry=fn;},authHook:fn=>{authHook=fn;},counts:()=>({attempts,writes,authReads,revision})};
}
test('read-only session reconciliation confirms committed draft or incident policy without creating absent submissions',async()=>{
  for(const intent of ['draft','incident-report']){
    const f=fixture(intent),service=f.make();await assert.rejects(service.reconcile(f.request),deny);
    assert.equal(f.counts().writes,0);assert.equal(f.rows().length,0);
    const result=await service.submit(f.request),before=copy(f.rows());
    assert.deepEqual(await service.reconcile(f.request),result);assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
  }
});

test('reconciliation session rejects anonymous disabled expired revoked and client-claimed receipts without writes or sensitive output',async()=>{
  const anonymous=fixture();let bodyReads=0;
  const request={get data(){bodyReads++;throw Error('PRIVATE');}};
  await assert.rejects(anonymous.make().reconcile(request),e=>e.code==='unauthenticated');assert.equal(bodyReads,0);
  await assert.rejects(anonymous.make({readActivationMode:()=> 'disabled'}).reconcile(anonymous.request),e=>e.code==='failed-precondition');
  assert.equal(anonymous.counts().attempts,0);
  for(const mutate of [f=>f.clock(1200),f=>f.auth.disabled=true,
    f=>f.auth.tokensValidAfterTime=new Date(999000).toISOString(),f=>f.request.data.receipt={status:'submitted'}]){
    const f=fixture(),service=f.make();await service.submit(f.request);const before=copy(f.rows());mutate(f);
    await assert.rejects(service.reconcile(f.request),deny);assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
  }
});

test('reconciliation session retry observes newly revoked Auth and has no write or stale confirmation fallback',async()=>{
  const f=fixture(),service=f.make();await service.submit(f.request);const before=copy(f.rows()),attempts=f.counts().attempts;
  f.retry(()=>f.auth.tokensValidAfterTime=new Date(999000).toISOString());
  await assert.rejects(service.reconcile(f.request),deny);assert.equal(f.counts().attempts,attempts+2);
  assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
});

test('modeled lost submission response is reconciled from committed server receipts without retrying or promoting a draft',async()=>{
  for(const intent of ['draft','incident-report']){
    const f=fixture(intent),run=f.options.db.runTransaction;let loseResponse=true;
    f.options.db.runTransaction=async(...args)=>{const result=await run(...args);
      if(loseResponse){loseResponse=false;throw Error('PRIVATE_AFTER_COMMIT');}return result;};
    const service=f.make();await assert.rejects(service.submit(f.request),deny);
    assert.equal(f.counts().writes,3);const before=copy(f.rows());
    const result=await service.reconcile(f.request);
    assert.equal(result.status,intent==='draft'?'draft':'needs-review');
    assert.equal(f.counts().writes,3);assert.deepEqual(f.rows(),before);
  }
});

test('anonymous and disabled submission paths stop before request body or backend construction',async()=>{
  const f=fixture();let bodyReads=0,backend=0;
  const request={};Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;throw Error('private');}});
  const db=new Proxy({},{get(){backend++;throw Error('private backend');}});
  await assert.rejects(f.make({db}).submit(request),e=>e.code==='unauthenticated'&&e.message==='Authentication required.');
  Object.defineProperty(request,'auth',{enumerable:true,value:f.request.auth});
  for(const mode of ['disabled',undefined,'ENABLE'])await assert.rejects(f.make({db,readActivationMode:()=>mode}).submit(request),e=>e.code==='failed-precondition');
  assert.equal(bodyReads,0);assert.equal(backend,0);assert.equal(f.counts().authReads,0);
});
test('actual draft and incident writer reuses fresh ordinary session with no invented MFA and atomically replays three receipts',async()=>{
  for(const intent of ['draft','incident-report']){
    const f=fixture(intent),service=f.make(),result=await service.submit(f.request),before=copy(f.rows());
    assert.equal(result.status,intent==='draft'?'draft':'needs-review');assert.equal(f.rows().length,3);assert.equal(f.counts().writes,3);
    assert.deepEqual(await service.submit(f.request),result);assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
    assert.ok(f.counts().authReads>=2);assert.equal(Object.hasOwn(f.request.auth.token,'firebase'),false);
  }
});
test('expired revoked disabled unverified or misbound sessions deny initial submission with no receipts',async()=>{
  for(const mutate of [f=>f.auth.disabled=true,f=>f.auth.emailVerified=false,f=>f.auth.email='other@example.invalid',
    f=>f.auth.tokensValidAfterTime=new Date(999000).toISOString(),f=>f.clock(1200),f=>f.request.auth.token.iat=1300,
    f=>f.request.auth.uid='other',f=>f.request.auth.token.email_verified=false]){
    const f=fixture();mutate(f);await assert.rejects(f.make().submit(f.request),deny);assert.equal(f.rows().length,0);assert.equal(f.counts().writes,0);
  }
});
test('completed replay rechecks current session and receipt integrity without recreating audit or returning stale eligibility',async()=>{
  const f=fixture(),service=f.make();await service.submit(f.request);const before=copy(f.rows());
  f.auth.tokensValidAfterTime=new Date(999000).toISOString();await assert.rejects(service.submit(f.request),deny);
  assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  const audit=f.rows().find(([p])=>p.startsWith('employeeFieldSubmissionAudits/'));f.docs.delete(audit[0]);
  await assert.rejects(service.submit(f.request),deny);assert.equal(f.rows().length,2);assert.equal(f.counts().writes,3);
});
test('transaction retry observes newly revoked Auth and commits none of the first attempt planned writes',async()=>{
  const f=fixture();f.retry(()=>{f.auth.tokensValidAfterTime=new Date(999000).toISOString();});
  await assert.rejects(f.make().submit(f.request),deny);assert.equal(f.counts().attempts,2);assert.equal(f.counts().writes,0);assert.equal(f.rows().length,0);
});
test('copied server session and normalized request cannot be replaced across await; body authority/intent fields reject',async()=>{
  const f=fixture();f.authHook(()=>{f.request.auth.uid='forged';f.request.auth.token.exp=0;f.request.data.projectId='other';});
  const result=await f.make().submit(f.request);const row=f.docs.get('projects/project-1/fieldForms/'+result.submissionId);
  assert.equal(row.binding.authUid,'auth-1');assert.equal(row.binding.projectId,'project-1');
  for(const field of ['auth','actorUid','intent','binding','completion']){
    const g=fixture();g.request.data[field]=field==='intent'?'final':'forged';
    await assert.rejects(g.make().submit(g.request),deny);assert.equal(g.counts().attempts,0);assert.equal(g.rows().length,0);
  }
});
test('configuration intent is explicit and captured; accessors overrides and sensitive provider errors never become output',async()=>{
  const f=fixture();for(const patch of [{intent:undefined},{intent:'auto'},{reviewInspection:()=>true},{readTimestamp:()=>({})}])
    assert.throws(()=>f.make(patch),/^Error: LINKED_FIELD_SUBMISSION_SESSION_CONFIGURATION_DENIED$/);
  let getter=0;const options={...f.options};Object.defineProperty(options,'intent',{enumerable:true,get(){getter++;throw Error('private config');}});
  assert.throws(()=>create(options),/^Error: LINKED_FIELD_SUBMISSION_SESSION_CONFIGURATION_DENIED$/);assert.equal(getter,0);
  const service=f.make();f.options.intent='final';assert.equal((await service.submit(f.request)).status,'draft');
  const g=fixture();let errorGetter=0;g.options.authApi.getUser=async()=>{throw Object.defineProperty({},'code',{get(){errorGetter++;throw Error('private token');}});};
  await assert.rejects(g.make().submit(g.request),deny);assert.equal(errorGetter,0);
});
test('submission remains absent from configured entries while only the undeployed composer replaces its inert route',()=>{
  for(const name of ['functions/index.js','functions-employee-link/index.js'])
    assert.doesNotMatch(fs.readFileSync(new URL('../'+name,import.meta.url),'utf8'),/linked-field-submission-session|createLinkedFieldSubmissionSession/);
  const composer=fs.readFileSync(new URL('../tools/package8-linked-field-candidate-source.py',import.meta.url),'utf8');
  assert.match(composer,/createLinkedFieldSubmissionCallableCandidate\(options\)/);
  assert.match(composer,/\.\.\.base, \.\.\.added, \.\.\.catalog, \.\.\.submission/);
});
test('actual submission receipts compose with session history and current revocation denies the later read',async()=>{
  for(const intent of ['draft','incident-report']){
    const f=fixture(intent),result=await f.make().submit(f.request);
    const {intent:unused,...options}=f.options;
    const reader=createLinkedFieldSessionService(options);
    const request={auth:f.request.auth,data:{projectId:'project-1',submissionId:result.submissionId}};
    const view=await reader.getRecord(request);
    assert.equal(view.id,result.submissionId);assert.equal(view.status,result.status);
    assert.equal(view.formKey,f.request.data.formType);
    assert.deepEqual(view.documentData,f.request.data.boundedFormPayload);
    const before=copy(f.rows());f.auth.tokensValidAfterTime=new Date(999000).toISOString();
    await assert.rejects(reader.getRecord(request),e=>e.code==='permission-denied');
    assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
  }
});
function callableOptions(f){
  const {intent,...options}=f.options;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  return {...options,HttpsError,onCall:(caps,handler)=>{
    assert.equal(caps.region,'us-central1');assert.equal(caps.maxInstances,1);assert.equal(caps.concurrency,1);
    return handler;
  },serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
}

test('inactive reconciliation callable composes actual session and receipts with fixed submitted intent, no new writes or body contents in reply',async()=>{
  const {createLinkedFieldReconciliationCallableCandidate:reconciliation}=require('../functions/linked-field-reconciliation-callable-candidate');
  for(const type of ['harness-checklist','incident-report']){
    const f=fixture(type==='incident-report'?'incident-report':'final');
    if(type==='harness-checklist'){
      f.request.data.boundedFormPayload={date:'2026-10-26',inspector_name:'Synthetic inspector'};
      for(const [key,rule] of Object.entries(formCatalog.forms[type]))if(rule.kind==='radio')f.request.data.boundedFormPayload[key]=rule.values[0];
    }
    const options=callableOptions(f),writer=createLinkedFieldSubmissionCallableCandidate(options),reader=reconciliation(options);
    assert.deepEqual(Object.keys(reader),['reconcileLinkedEmployeeFieldSubmissionV1']);
    await assert.rejects(reader.reconcileLinkedEmployeeFieldSubmissionV1(f.request),deny);assert.equal(f.counts().writes,0);
    const result=await writer.submitLinkedEmployeeFieldFormV2(f.request),before=copy(f.rows());
    assert.deepEqual(await reader.reconcileLinkedEmployeeFieldSubmissionV1(f.request),result);
    assert.deepEqual(Object.keys(result).sort(),['correlationId','status','submissionId']);assert.deepEqual(f.rows(),before);assert.equal(f.counts().writes,3);
    f.request.data.intent='draft';await assert.rejects(reader.reconcileLinkedEmployeeFieldSubmissionV1(f.request),deny);assert.equal(f.counts().writes,3);
  }
  const f=fixture(),draft=await f.make().submit(f.request);assert.equal(draft.status,'draft');
  await assert.rejects(reconciliation(callableOptions(f)).reconcileLinkedEmployeeFieldSubmissionV1(f.request),deny);
  assert.equal(f.counts().writes,3);assert.equal(f.rows()[0][1].completion.state,'draft');
});

test('inactive reconciliation callable stops anonymous or disabled requests before body/backend, and stays out of active entries and source composer',async()=>{
  const {createLinkedFieldReconciliationCallableCandidate:reconciliation}=require('../functions/linked-field-reconciliation-callable-candidate');
  const f=fixture();let bodyReads=0,backendReads=0;
  const options={...callableOptions(f),db:new Proxy({},{get(){backendReads++;throw Error('PRIVATE');}})};
  const request={};Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;throw Error('PRIVATE');}});
  await assert.rejects(reconciliation(options).reconcileLinkedEmployeeFieldSubmissionV1(request),e=>e.code==='unauthenticated');
  request.auth=f.request.auth;
  await assert.rejects(reconciliation({...options,readActivationMode:()=> 'disabled'}).reconcileLinkedEmployeeFieldSubmissionV1(request),e=>e.code==='failed-precondition');
  assert.equal(bodyReads,0);assert.equal(backendReads,0);
  const {createLinkedFieldCallableTransport:transport}=require('../functions/linked-field-callable-transport');
  assert.throws(()=>transport(options,{reconcileLinkedEmployeeFieldSubmissionV1:'submit'},()=>({})),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  assert.throws(()=>reconciliation({...options,intent:'draft'}),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  for(const name of ['functions/index.js','functions-employee-link/index.js','tools/package8-linked-field-candidate-source.py','tools/package8-ordinary-history-source.py'])
    assert.doesNotMatch(fs.readFileSync(new URL('../'+name,import.meta.url),'utf8'),/reconcileLinkedEmployeeFieldSubmissionV1|linked-field-reconciliation-callable-candidate/);
});
test('actual submit callable/session/writer/history chain creates and reads a final inspection or needs-review incident',async()=>{
  for(const type of ['harness-checklist','incident-report']){
    const f=fixture(type==='incident-report'?'incident-report':'final');
    if(type==='harness-checklist'){
      f.request.data.boundedFormPayload={date:'2026-10-26',inspector_name:'Synthetic inspector'};
      for(const [key,rule] of Object.entries(formCatalog.forms[type]))if(rule.kind==='radio')f.request.data.boundedFormPayload[key]=rule.values[0];
    }
    const options=callableOptions(f),api=createLinkedFieldSubmissionCallableCandidate(options);
    assert.deepEqual(Object.keys(api),['submitLinkedEmployeeFieldFormV2']);
    const result=await api.submitLinkedEmployeeFieldFormV2(f.request);
    assert.equal(result.status,type==='incident-report'?'needs-review':'completed');assert.equal(f.counts().writes,3);
    assert.deepEqual(await api.submitLinkedEmployeeFieldFormV2(f.request),result);assert.equal(f.counts().writes,3);
    const history=createLinkedFieldCallableCandidate(options);
    const view=await history.getLinkedEmployeeFieldRecordV1({auth:f.request.auth,data:{projectId:'project-1',submissionId:result.submissionId}});
    assert.equal(view.id,result.submissionId);assert.equal(view.status,result.status);assert.equal(view.formKey,type);
    f.auth.tokensValidAfterTime=new Date(999000).toISOString();
    await assert.rejects(history.getLinkedEmployeeFieldRecordV1({auth:f.request.auth,data:{projectId:'project-1',submissionId:result.submissionId}}),e=>e.code==='permission-denied');
  }
});
test('submit callable cannot treat partial inspection or caller-supplied intent/actor as a valid final submission',async()=>{
  for(const field of [null,'intent','actorUid','completion']){
    const f=fixture();if(field)f.request.data[field]=field==='intent'?'draft':'forged';
    const api=createLinkedFieldSubmissionCallableCandidate(callableOptions(f));
    await assert.rejects(api.submitLinkedEmployeeFieldFormV2(f.request),e=>e.code==='permission-denied');
    assert.equal(f.rows().length,0);assert.equal(f.counts().writes,0);
  }
});
test('new submission callable has anonymous/disabled early guards before body or any backend dependency',async()=>{
  const f=fixture(),options=callableOptions(f);let bodyReads=0,backendReads=0;
  options.db=new Proxy({},{get(){backendReads++;throw Error('private');}});
  const request={};Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;throw Error('private');}});
  const api=createLinkedFieldSubmissionCallableCandidate(options);
  await assert.rejects(api.submitLinkedEmployeeFieldFormV2(request),e=>e.code==='unauthenticated');
  Object.defineProperty(request,'auth',{enumerable:true,value:f.request.auth});options.readActivationMode=()=> 'disabled';
  const disabled=createLinkedFieldSubmissionCallableCandidate(options);
  await assert.rejects(disabled.submitLinkedEmployeeFieldFormV2(request),e=>e.code==='failed-precondition');
  assert.equal(bodyReads,0);assert.equal(backendReads,0);assert.equal(f.counts().writes,0);
});
