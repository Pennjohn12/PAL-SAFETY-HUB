// Actual local factories/session/policy/controller with modeled Firebase
// transport/Auth/store/DOM ports. No SDK/network/browser/emulator execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {historyFixture} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createIncidentReviewerStatusCallableCandidate:createCandidate}=require('../functions/incident-reviewer-status-callable-candidate');
const {createLinkedFieldCallableTransport}=require('../functions/linked-field-callable-transport');
const read=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
const compile=(name,exported)=>new Function(read(name).replace('export function','function')+';return '+exported+';')();
const createPort=compile('incident-reviewer-status-sdk-port.js','createIncidentReviewerStatusSdkPort');
const createController=compile('incident-reviewer-status-controller.js','createIncidentReviewerStatusController');
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
class FieldValue{static serverTimestamp(){return new FieldValue();}}
const name='getIncidentReviewerAssignmentStatusV1',SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
function fixture(){
  const f=historyFixture(),record=structuredClone(f.record),hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
  const docs=new Map(),caps=[],calls=[];let mode='enabled';
  const user={uid:'admin-1',email:'admin-1@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString(),
    multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}};
  docs.set('users/admin-1',{uid:user.uid,email:user.email,role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  docs.set('projects/project-1/fieldForms/'+f.request.submissionId,record);
  const common=Object.fromEntries(['schemaVersion','operationId','requestFingerprint','correlationId','createdAt'].map(k=>[k,record[k]]));
  docs.set('employeeFieldSubmissionOperations/'+record.operationId,{...common,binding:record.binding,completion:record.completion,
    result:{status:record.completion.state,submissionId:f.request.submissionId,correlationId:record.correlationId}});
  const v='linked-field-submission-v1';
  docs.set('employeeFieldSubmissionAudits/'+record.operationId,{...common,event:'field-submission-created',result:record.completion.state,
    completionPolicyVersion:record.completion.policyVersion,actorHash:hash([v,'actor',record.binding.authUid]),
    employeeHash:hash([v,'employee',record.binding.employeeId]),projectHash:hash([v,'project','project-1']),
    bindingHash:hash(record.binding),submissionId:f.request.submissionId});
  const db={doc:path=>({path}),runTransaction:async(callback,settings)=>{
    assert.deepEqual(settings,{maxAttempts:3});let writing=false;const pending=[];
    const result=await callback({get:async ref=>{assert.equal(writing,false);const row=docs.get(ref.path);
      return {exists:docs.has(ref.path),data:()=>{const data=structuredClone(row);if(data.createdAt)data.createdAt=new Timestamp(data.createdAt.seconds,data.createdAt.nanoseconds);return data;}};},
      create:(ref,value)=>{writing=true;assert.match(ref.path,/^incidentReviewerAudits\/lookup_[0-9a-f]{64}$/);
        const {createdAt,...fields}=value;assert.ok(createdAt instanceof FieldValue);pending.push([ref.path,{...structuredClone(fields),createdAt:{seconds:1000,nanoseconds:123000}}]);}});
    assert.ok(pending.every(([p])=>!docs.has(p)));for(const [p,row] of pending)docs.set(p,row);return result;
  }};
  const options={onCall:(value,callback)=>{caps.push(value);return callback;},HttpsError,db,authApi:{getUser:async uid=>{assert.equal(uid,user.uid);return structuredClone(user);}},
    Timestamp,FieldValue,now:()=>1000,readActivationMode:()=>mode,serviceAccount:SA};
  const auth={uid:user.uid,token:{email:user.email,email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}};
  const body={...f.request,reviewerUid:'auth-2',correlationId:'correlation-123'};
  return {options,docs,user,caps,calls,auth,body,mode:value=>{mode=value;}};
}
test('status callable declares exact bounded caps and anonymous/disabled guards before body/backend',async()=>{
  const f=fixture();let backend=0,body=0;const blocked=new Proxy({},{get(){backend++;throw Error('private');}});
  const routes=createCandidate({...f.options,db:blocked,authApi:blocked});assert.deepEqual(Object.keys(routes),[name]);assert.ok(Object.isFrozen(routes));
  assert.deepEqual(f.caps,[{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:SA}]);
  await assert.rejects(routes[name]({}),e=>e instanceof HttpsError&&e.code==='unauthenticated');
  const request={auth:f.auth};Object.defineProperty(request,'data',{enumerable:true,get(){body++;throw Error('private');}});
  f.mode('disabled');await assert.rejects(routes[name](request),e=>e instanceof HttpsError&&e.code==='failed-precondition');
  assert.equal(backend,0);assert.equal(body,0);
});
test('status Staging port/controller/callable/session/policy/store compose to an audited minimal result then deny live revocation',async()=>{
  const f=fixture(),route=createCandidate(f.options)[name],bindings=[];
  const port=createPort({app:{options:{projectId:'pal-safety-hub-staging'}},getFunctions:(_app,region)=>{bindings.push(region);return {};},
    httpsCallable:(_functions,callableName)=>{bindings.push(callableName);return async data=>{f.calls.push(data);return {data:await route({auth:f.auth,data})};};},
    readActivationMode:()=> 'enabled'});
  assert.deepEqual(bindings,['us-central1',name]);assert.equal(f.calls.length,0);let view=null;
  const controller=createController({lookupStatus:port.getStatus,getContext:()=>({actorUid:'admin-1',projectId:'project-1'}),
    readActivationMode:()=> 'enabled',render:r=>{view=r;},clear:()=>{view=null;}});
  assert.equal((await controller.load(f.body)).status,'loaded');assert.deepEqual(view,{state:'absent',version:0,correlationId:f.body.correlationId});
  assert.equal([...f.docs.keys()].filter(p=>p.startsWith('incidentReviewerAudits/lookup_')).length,1);
  assert.ok(![...f.docs.keys()].some(p=>p.startsWith('incidentReviewerGrants/')));
  assert.doesNotMatch(JSON.stringify(view),/payload|description|Initial|email|reviewerUid|factor|auditId/);
  f.user.tokensValidAfterTime=new Date(999000).toISOString();assert.equal((await controller.load(f.body)).status,'denied');
  assert.equal(view,null);assert.equal(f.calls.length,2);assert.equal([...f.docs.keys()].filter(p=>p.startsWith('incidentReviewerAudits/lookup_')).length,1);
});
test('shared candidate transport rejects unknown/mismatched route bindings configuration and accessors without registration',()=>{
  const f=fixture();
  for(const routes of [{unknown:'getStatus'},{[name]:'changeReviewer'},Object.create({[name]:'getStatus'}),{}])
    assert.throws(()=>createLinkedFieldCallableTransport(f.options,routes,()=>({})),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  for(const patch of [{region:'other'},{serviceAccount:'default'},{onCall:()=>null},{readActivationMode:'enabled'}])
    assert.throws(()=>createCandidate({...f.options,...patch}),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  let getters=0;const routes={};Object.defineProperty(routes,name,{enumerable:true,get(){getters++;throw Error('private');}});
  assert.throws(()=>createLinkedFieldCallableTransport(f.options,routes,()=>({})),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  assert.equal(getters,0);assert.equal(f.caps.length,0);
});
test('status client transport refuses disabled Production unknown and malformed configurations without any binding/request',()=>{
  let calls=0;
  const base={app:{options:{projectId:'pal-safety-hub-staging'}},getFunctions:()=>{calls++;return {};},httpsCallable:()=>{calls++;return ()=>{};},readActivationMode:()=> 'enabled'};
  for(const patch of [{app:{options:{projectId:'pal-safety-hub'}}},{app:{options:{projectId:'unknown'}}},
    {readActivationMode:()=> 'disabled'},{readActivationMode:()=>undefined},{region:'other'},{functionName:'other'}])
    assert.throws(()=>createPort({...base,...patch}),/^Error: INCIDENT_REVIEWER_STATUS_TRANSPORT_UNAVAILABLE$/);
  const getter={...base};Object.defineProperty(getter,'app',{enumerable:true,get(){calls++;throw Error('private');}});
  assert.throws(()=>createPort(getter),/^Error: INCIDENT_REVIEWER_STATUS_TRANSPORT_UNAVAILABLE$/);assert.equal(calls,0);
});
test('status client transport rechecks activation around binding/request and suppresses late/provider errors without retry',async()=>{
  for(const when of ['functions','callable','reply','failure']){
    let enabled=true,calls=0;
    const options={app:{options:{projectId:'pal-safety-hub-staging'}},readActivationMode:()=>enabled?'enabled':'disabled',
      getFunctions:()=>{if(when==='functions')enabled=false;return {};},httpsCallable:()=>{
        if(when==='callable')enabled=false;return async()=>{calls++;if(when==='failure')throw Error('private credential');enabled=false;return {data:{private:'must not escape'}};};}};
    if(['functions','callable'].includes(when)){assert.throws(()=>createPort(options),/^Error: INCIDENT_REVIEWER_STATUS_TRANSPORT_UNAVAILABLE$/);assert.equal(calls,0);}
    else{const port=createPort(options);await assert.rejects(port.getStatus({}),/^Error: INCIDENT_REVIEWER_STATUS_TRANSPORT_UNAVAILABLE$/);assert.equal(calls,1);}
  }
});
test('status transport remains outside configured entries and the default ten-route bundle',()=>{
  for(const file of ['functions/index.js','functions-employee-link/index.js','projects.html'])
    assert.doesNotMatch(fs.readFileSync(new URL('../'+file,import.meta.url),'utf8'),/getIncidentReviewerAssignmentStatusV1|incident-reviewer-status-sdk-port/);
  const manifest=JSON.parse(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json',import.meta.url),'utf8'));
  assert.equal(manifest.callableNames.length,10);assert.ok(!manifest.callableNames.includes(name));
  assert.ok(!manifest.files.some(r=>r.source==='functions/incident-reviewer-status-callable-candidate.js'));
});
