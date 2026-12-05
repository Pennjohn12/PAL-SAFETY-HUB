import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionService:createAuthor}=require('../functions/daily-safety-revision-service.js');
const {createDailySafetyRevisionAssignmentService:create}=require('../functions/daily-safety-revision-assignment-service.js');
const {createDailySafetyRevisionSignatureService:createSign}=require('../functions/daily-safety-revision-signature-service.js');
const module={exports:{}};new Function('module','exports',buildLegacyIncidentCandidates().policy)(module,module.exports);
const canUseLegacyFieldForm=module.exports.canUseLegacyFieldForm,denied={code:'permission-denied',message:'Daily safety attendee assignment is unavailable.'};
async function setup(two=false){
  const f=fixture();let mode='enabled';f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  Object.assign(f.docs.get('users/auth-1'),{role:'foreman',accessLevel:'foreman'});
  Object.assign(f.docs.get('projects/project-1'),{foremanUids:['auth-1'],memberUids:['auth-1','admin-9']});
  const adminUser={uid:'admin-9',email:'admin@example.invalid',emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString(),
    multiFactor:{enrolledFactors:[{uid:'admin-factor',factorId:'phone'}]}};
  f.docs.set('users/admin-9',{uid:adminUser.uid,email:adminUser.email,role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  const authApi={getUser:async uid=>uid==='admin-9'?structuredClone(adminUser):f.options.authApi.getUser(uid)};
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
  const adminAuth={uid:'admin-9',token:{email:adminUser.email,email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'admin-factor'}}};
  const options={...f.options,authApi,now:()=>1000,readActivationMode:()=>mode,canUseLegacyFieldForm};
  const signIns=[{printName:'Same name',signature:'Old attendee'}];if(two)signIns.push({printName:'Same name',signature:'Other old attendee'});
  f.docs.set('projects/project-1/fieldForms/sheet-1',{formKey:'daily-safety-meeting',documentData:{notes:'Original',supervisor_signature:'Old',supervisor_date:'2026-10-31',signIns}});
  const author=createAuthor(options),base=await author.getBase({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
  const revision=await author.createRevision({auth,data:{projectId:'project-1',parentId:'sheet-1',expectedParentFingerprint:base.parentFingerprint,
    changes:{notes:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}});
  const revisionPath='projects/project-1/fieldForms/'+revision.revisionId,fp=f.docs.get(revisionPath).signoffRequirement.revisionFingerprint;
  const body={projectId:'project-1',revisionId:revision.revisionId,slotId:'attendee:0',expectedRevisionFingerprint:fp,attendeeUid:'auth-1',
    expectedEmployeeId:'employee-1',expectedLinkVersion:2,identityVerified:true,reason:'Explicit identity review against selected employee',correlationId:'assignment-correlation-123',idempotencyKey:'assignment-idempotency-123'};
  const request=()=>({auth:adminAuth,data:structuredClone(body)}),service=create(options),sign=createSign(options);
  const signatureRequest=slotId=>({auth,data:{projectId:'project-1',revisionId:revision.revisionId,slotId,expectedRevisionFingerprint:fp,
    signature:'Fresh own signature',confirmed:true,correlationId:'sign-correlation-123',idempotencyKey:'sign-idempotency-'+slotId.replace(':','-')}});
  const assignments=()=>[...f.docs].filter(([p])=>/^dailySafetyRevision(?:SignerBindings|AssignmentClaims|AssignmentOperations|AssignmentAudits)\//.test(p));
  return {...f,options,adminUser,adminAuth,authRequest:auth,service,sign,body,revisionPath,request,signatureRequest,assignments,setMode:v=>mode=v};
}
test('fresh Admin review records atomic binding both one-to-one claims operation and audit without changing either sheet',async()=>{
  const f=await setup(),revision=structuredClone(f.docs.get(f.revisionPath)),result=await f.service.assignRevisionAttendee(f.request());
  assert.equal(result.status,'assignment-recorded');assert.equal(f.assignments().length,5);assert.equal(f.counts().commits,2);
  assert.equal(new Set(f.assignments().map(([,r])=>JSON.stringify(r.createdAt))).size,1);
  assert.deepEqual(f.docs.get(f.revisionPath),revision);assert.equal(f.docs.get('projects/project-1/fieldForms/sheet-1').documentData.signIns[0].signature,'Old attendee');
});
test('held attendee becomes eligible only after exact audited mapping then own signature and explicit confirmation',async()=>{
  const f=await setup(),request=f.signatureRequest('attendee:0');
  assert.deepEqual(await f.sign.signRevision(request),{status:'held-unresolved-signer'});
  const assignment=await f.service.assignRevisionAttendee(f.request()),signed=await f.sign.signRevision(request);
  const receipt=f.docs.get('dailySafetyRevisionSignatures/'+signed.signatureId);
  assert.equal(receipt.assignmentId,assignment.assignmentId);assert.equal(receipt.employeeId,'employee-1');assert.equal(receipt.linkVersion,2);
  assert.deepEqual(await f.sign.reconcileRevisionSignature(request),signed);assert.equal(f.counts().commits,3);
  assert.equal(f.docs.get(f.revisionPath).state,'awaiting-fresh-signoff');
});
test('unverified identity stays held; no name email or directory uniqueness auto-assigns it',async()=>{
  const f=await setup(),r=f.request();r.data.identityVerified=false;
  assert.deepEqual(await f.service.assignRevisionAttendee(r),{status:'held-unverified-identity'});assert.equal(f.assignments().length,0);
  assert.deepEqual(await f.sign.signRevision(f.signatureRequest('attendee:0')),{status:'held-unresolved-signer'});
});
test('only active fresh-MFA Admin with explicit current project access can resolve',async()=>{
  for(const mutate of [f=>Object.assign(f.docs.get('users/admin-9'),{role:'office',accessLevel:'office'}),
    f=>f.docs.get('users/admin-9').accessLevel='office',f=>delete f.adminAuth.token.firebase,
    f=>f.adminAuth.token.auth_time=600,f=>f.adminUser.multiFactor.enrolledFactors=[],f=>f.adminUser.disabled=true,
    f=>f.docs.get('users/admin-9').factorOperationLock='busy',f=>f.docs.get('projects/project-1').memberUids=['auth-1']]){
    const f=await setup();mutate(f);await assert.rejects(f.service.assignRevisionAttendee(f.request()),denied);assert.equal(f.assignments().length,0);
  }
});
test('self grants supervisor mappings unknown slots changed content and forged target identity versions deny',async()=>{
  const f=await setup();for(const patch of [{attendeeUid:'admin-9'},{slotId:'supervisor'},{slotId:'attendee:9'},
    {expectedRevisionFingerprint:'0'.repeat(64)},{expectedEmployeeId:'another'},{expectedLinkVersion:3}]){
    await assert.rejects(f.service.assignRevisionAttendee({auth:f.adminAuth,data:{...f.body,...patch}}),denied);
  }assert.equal(f.assignments().length,0);
});
test('exact assignment replay and read-only confirmation never create another grant or audit',async()=>{
  const f=await setup(),r=f.request(),first=await f.service.assignRevisionAttendee(r),before=structuredClone(f.assignments());
  assert.deepEqual(await f.service.assignRevisionAttendee(r),first);assert.deepEqual(await f.service.reconcileRevisionAttendeeAssignment(r),first);
  assert.deepEqual(f.assignments(),before);assert.equal(f.counts().commits,2);
});
test('absent reconciliation changed reason correlation or key and duplicate-name second slot cannot repair or replace',async()=>{
  const empty=await setup();await assert.rejects(empty.service.reconcileRevisionAttendeeAssignment(empty.request()),denied);assert.equal(empty.assignments().length,0);
  const f=await setup(true),r=f.request();await f.service.assignRevisionAttendee(r);const before=structuredClone(f.assignments());
  for(const patch of [{reason:'Other reason'},{correlationId:'assignment-correlation-other'},{idempotencyKey:'assignment-idempotency-other'},
    {slotId:'attendee:1',idempotencyKey:'assignment-idempotency-slot2'}]){
    await assert.rejects(f.service.assignRevisionAttendee({auth:f.adminAuth,data:{...r.data,...patch}}),denied);
  }
  assert.deepEqual(f.assignments(),before);assert.equal(f.counts().commits,2);
});
test('each failed create rolls back binding both claims operation and audit',async()=>{
  for(const n of [1,2,3,4,5]){const f=await setup();f.failAt(n);await assert.rejects(f.service.assignRevisionAttendee(f.request()),denied);
    assert.equal(f.assignments().length,0);assert.equal(f.counts().commits,1);}
});
test('torn tampered or time-inconsistent provenance refuses both replay and attendee signing without repair',async()=>{
  for(const mutate of [f=>f.docs.delete(f.assignments().find(([p])=>p.startsWith('dailySafetyRevisionAssignmentClaims/'))[0]),
    f=>f.assignments().find(([p])=>p.startsWith('dailySafetyRevisionAssignmentAudits/'))[1].identityVerified=false,
    f=>f.assignments()[0][1].assignedBy='auth-1',f=>f.assignments()[0][1].createdAt.nanoseconds++]){
    const f=await setup(),r=f.request();await f.service.assignRevisionAttendee(r);mutate(f);const before=structuredClone(f.assignments());
    await assert.rejects(f.service.reconcileRevisionAttendeeAssignment(r),denied);
    await assert.rejects(f.sign.signRevision(f.signatureRequest('attendee:0')),{code:'permission-denied'});assert.deepEqual(f.assignments(),before);
  }
});
test('target revoked locked duplicated or changed identity remains unassignable',async()=>{
  for(const mutate of [f=>f.auth.disabled=true,f=>f.docs.get('employeeIdentityLinks/auth-1').operationLock='busy',
    f=>f.docs.get('employeeIdentityClaims/employee-1').version=3,f=>f.docs.get('employees/employee-1').identityVersion++,
    f=>f.docs.set('employeeIdentityLinks/duplicate',{...f.docs.get('employeeIdentityLinks/auth-1')})]){
    const f=await setup();mutate(f);await assert.rejects(f.service.assignRevisionAttendee(f.request()),denied);assert.equal(f.assignments().length,0);
  }
});
test('retries recheck Admin authority target identity and gate; unchanged retry creates one assignment set',async()=>{
  for(const mutate of [f=>f.adminUser.disabled=true,f=>f.auth.disabled=true,f=>f.setMode('disabled')]){
    const f=await setup();f.onCommit(()=>mutate(f));await assert.rejects(f.service.assignRevisionAttendee(f.request()),denied);assert.equal(f.assignments().length,0);
  }
  const f=await setup();f.onCommit(()=>{});await f.service.assignRevisionAttendee(f.request());assert.equal(f.assignments().length,5);assert.equal(f.counts().commits,2);
});
test('timestamp-stage withdrawal aborts while post-commit uncertainty preserves explicit reconciliation',async()=>{
  const f=await setup(),before=create({...f.options,serverTimestamp:()=>{f.setMode('disabled');return {};}});
  await assert.rejects(before.assignRevisionAttendee(f.request()),denied);assert.equal(f.assignments().length,0);
  const g=await setup(),db=g.options.db,after=create({...g.options,db:{...db,runTransaction:async(...args)=>{const result=await db.runTransaction(...args);g.setMode('disabled');return result;}}});
  await assert.rejects(after.assignRevisionAttendee(g.request()),denied);assert.equal(g.assignments().length,5);
  g.setMode('enabled');assert.equal((await g.service.reconcileRevisionAttendeeAssignment(g.request())).status,'assignment-recorded');
});
test('mutable request copied before waits; getters and private provider text never escape',async()=>{
  const f=await setup(),r=f.request(),p=f.service.assignRevisionAttendee(r);r.data.reason='Mutated';await p;
  const op=f.assignments().find(([p])=>p.startsWith('dailySafetyRevisionAssignmentOperations/'))[1];assert.equal(op.request.reason,f.body.reason);
  let reads=0;const data={...f.body};Object.defineProperty(data,'reason',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  await assert.rejects(f.service.assignRevisionAttendee({auth:f.adminAuth,data}),denied);assert.equal(reads,0);
});
test('Admin factor withdrawal or target disablement during ledger reads prevents fresh commit and replay success',async()=>{
  for(const already of [false,true])for(const mutate of [f=>f.adminUser.multiFactor.enrolledFactors=[],f=>f.auth.disabled=true]){
    const f=await setup(),r=f.request();if(already)await f.service.assignRevisionAttendee(r);const before=structuredClone(f.assignments()),db=f.options.db;
    const service=create({...f.options,db:{...db,runTransaction:(callback,opts)=>db.runTransaction(tx=>callback({...tx,get:async ref=>{
      const snap=await tx.get(ref);if(ref.path?.startsWith('dailySafetyRevisionSignerBindings/'))mutate(f);return snap;
    }}),opts)}});
    await assert.rejects(service.assignRevisionAttendee(r),denied);assert.deepEqual(f.assignments(),before);
    assert.equal(f.counts().commits,already?2:1);
  }
});
