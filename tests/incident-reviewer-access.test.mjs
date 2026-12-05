import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import vm from 'node:vm';
import {historyFixture} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createIncidentReviewerAccess,createIncidentReviewerDecisionReader,createIncidentReviewerStatusAccess}=require('../functions/incident-reviewer-access');
const {createLinkedFieldHistoryTransaction}=require('../functions/linked-field-history-transaction');
const {snapshotLinkedFieldAuth:ah,snapshotLinkedFieldEmployee:eh}=require('../functions/linked-field-snapshot-providers');
const denied=p=>assert.rejects(p,/^Error: INCIDENT_REVIEWER_ACCESS_DENIED$/);
const readDenied=p=>assert.rejects(p,/^Error: LINKED_FIELD_READ_DENIED$/);
const clone=structuredClone;
function fixture(){
  const docs=new Map(),auths=new Map(),reads=[],writes=[];
  for(const uid of ['auth-1','auth-2']){
    const employeeId=uid==='auth-1'?'employee-1':'employee-2',email=uid+'@example.invalid';
    const user={uid,email,emailVerified:true,disabled:false};auths.set(uid,user);
    const employee={id:employeeId,emailCanonical:email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:email,employeeId,intakeId:'',state:'active',version:3,
      authSnapshotHash:ah(user),employeeSnapshotHash:eh(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:3};
    docs.set('users/'+uid,{uid,email,accountState:'active',disabled:false});docs.set('employees/'+employeeId,employee);
    docs.set('employeeIdentityLinks/'+uid,link);docs.set('employeeIdentityClaims/'+employeeId,
      Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
  }
  docs.set('users/admin-1',{uid:'admin-1',email:'admin-1@example.invalid',role:'admin',accessLevel:'admin',accountState:'active',disabled:false});
  auths.set('admin-1',{uid:'admin-1',email:'admin-1@example.invalid',emailVerified:true,disabled:false,
    tokensValidAfterTime:new Date(900000).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}});
  docs.set('projects/project-1',{status:'active',memberUids:['auth-1','auth-2'],foremanUids:[]});
  const f=historyFixture(),record=f.record,path='projects/project-1/fieldForms/'+f.request.submissionId;
  docs.set(path,record);
  const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex'),v='linked-field-submission-v1';
  const common=Object.fromEntries(['schemaVersion','operationId','requestFingerprint','correlationId','createdAt'].map(k=>[k,record[k]]));
  docs.set('employeeFieldSubmissionOperations/'+record.operationId,clone({...common,binding:record.binding,completion:record.completion,
    result:{status:record.completion.state,submissionId:f.request.submissionId,correlationId:record.correlationId}}));
  docs.set('employeeFieldSubmissionAudits/'+record.operationId,clone({...common,event:'field-submission-created',result:record.completion.state,
    completionPolicyVersion:record.completion.policyVersion,actorHash:hash([v,'actor',record.binding.authUid]),
    employeeHash:hash([v,'employee',record.binding.employeeId]),projectHash:hash([v,'project',record.binding.projectId]),
    bindingHash:hash(record.binding),submissionId:f.request.submissionId}));
  let revision=0,authCount=0,authHook=null,retryHook=null,commitFailure=false;
  const db={doc:path=>({path}),collection:collection=>({where:(field,op,value)=>({limit:cap=>({collection,field,op,value,cap})})}),
    runTransaction:async(callback,options)=>{
      assert.deepEqual(options,{maxAttempts:3});
      for(let attempt=0;attempt<3;attempt++){
        const start=revision,pending=[];let writing=false;
        const tx={get:async ref=>{
          assert.equal(writing,false,'all reads precede writes');
          if(ref.path){reads.push(ref.path);return {exists:docs.has(ref.path),data:()=>clone(docs.get(ref.path))};}
          assert.equal(ref.op,'==');assert.equal(ref.cap,2);
          return {size:[...docs].filter(([p,r])=>p.startsWith(ref.collection+'/')&&r[ref.field]===ref.value).slice(0,2).length};
        },create:(ref,value)=>{writing=true;pending.push({kind:'create',path:ref.path,value:clone(value)});},
        set:(ref,value)=>{writing=true;pending.push({kind:'set',path:ref.path,value:clone(value)});}};
        const result=await callback(tx);
        if(retryHook){const hook=retryHook;retryHook=null;hook();revision++;}
        if(start!==revision)continue;
        if(commitFailure)throw Error('sensitive storage/path/credential failure');
        for(const row of pending)if(row.kind==='create'&&docs.has(row.path))throw Error('COLLISION');
        for(const row of pending){docs.set(row.path,row.value);writes.push(row);}if(pending.length)revision++;
        return result;
      }throw Error('ABORTED');
    }};
  const options={db,authApi:{getUser:async uid=>{authCount++;if(authHook)authHook(uid,authCount);return clone(auths.get(uid));}},
    now:()=>1000,serverTimestamp:()=>({seconds:1000,nanoseconds:123}),readTimestamp:t=>({...t})};
  const service=createIncidentReviewerAccess(options),reader=createIncidentReviewerDecisionReader({db,readTimestamp:options.readTimestamp});
  const history=createLinkedFieldHistoryTransaction({db,authApi:options.authApi,readTimestamp:options.readTimestamp,readIncidentReviewerDecision:reader});
  const session={auth:{uid:'admin-1',token:{email:'admin-1@example.invalid',email_verified:true,auth_time:990,iat:995,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}}};
  const body={action:'grant',...f.request,reviewerUid:'auth-2',expectedVersion:0,correlationId:'correlation-123',idempotencyKey:'reviewer-grant-1'};
  return {docs,auths,reads,writes,options,service,reader,history,session,body,path,
    execute:patch=>service.execute({...body,...patch},session),
    authHook:hook=>{authHook=hook;},retry:hook=>{retryHook=hook;},failCommit:()=>{commitFailure=true;}};
}
const entries=(f,ns)=>[...f.docs].filter(([p])=>p.startsWith(ns+'/'));
const grant=f=>entries(f,'incidentReviewerGrants')[0][1];
const revoke={action:'revoke',expectedVersion:1,idempotencyKey:'reviewer-revoke-2'};

function statusFixture(){
  const f=fixture();let nonce=0;
  const options={...f.options,newAuditId:()=> (++nonce).toString(16).padStart(64,'0')};
  const status=createIncidentReviewerStatusAccess(options);
  const body=Object.fromEntries(['projectId','submissionId','reviewerUid','correlationId'].map(k=>[k,f.body[k]]));
  return {...f,status,statusOptions:options,statusBody:body,lookup:(patch={},session=f.session)=>status.getStatus({...body,...patch},session)};
}
const lookupAudits=f=>entries(f,'incidentReviewerAudits').filter(([p])=>p.startsWith('incidentReviewerAudits/lookup_'));

test('assignment status returns only absent/active/revoked version after immutable audit and never changes a grant',async()=>{
  const f=statusFixture();
  const absent=await f.lookup();assert.deepEqual(absent,{state:'absent',version:0,correlationId:f.body.correlationId});assert.ok(Object.isFrozen(absent));
  assert.equal(f.writes.length,1);assert.equal(entries(f,'incidentReviewerGrants').length,0);
  await f.execute();const before=clone(grant(f));
  assert.deepEqual(await f.lookup(),{state:'active',version:1,correlationId:f.body.correlationId});assert.deepEqual(grant(f),before);
  await f.execute(revoke);assert.deepEqual(await f.lookup(),{state:'revoked',version:2,correlationId:f.body.correlationId});
  assert.equal(grant(f).state,'revoked');assert.equal(f.writes.length,9);assert.equal(lookupAudits(f).length,3);
  for(const [path,audit] of lookupAudits(f)){
    assert.match(path,/\/lookup_[a-f0-9]{64}$/);assert.equal(audit.schemaVersion,'incident-reviewer-status-v1');
    assert.equal(audit.event,'incident-reviewer-assignment-status-viewed');
    assert.doesNotMatch(JSON.stringify(audit),/auth-2|admin-1|example.invalid|factor-1|Initial synthetic|correlation-123/);
    for(const key of ['adminHash','reviewerHash','projectHash','incidentHash','correlationHash'])assert.match(audit[key],/^[a-f0-9]{64}$/);
  }
});
test('assignment status enforces the same current Admin fresh MFA before incident/grant reads and creates no audit on denial',async()=>{
  for(const mutate of [f=>Object.assign(f.docs.get('users/admin-1'),{role:'office',accessLevel:'office'}),
    f=>f.docs.get('users/admin-1').disabled=true,f=>f.docs.get('users/admin-1').accountState='pending',
    f=>f.docs.get('users/admin-1').factorOperationLock={operationId:'pending'},f=>f.auths.get('admin-1').disabled=true,
    f=>f.auths.get('admin-1').emailVerified=false,f=>f.auths.get('admin-1').tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.auths.get('admin-1').multiFactor.enrolledFactors=[],f=>f.session.auth.token.auth_time=699,
    f=>f.session.auth.token.firebase.second_factor_identifier='missing-factor',f=>delete f.session.auth.token.firebase]){
    const f=statusFixture();mutate(f);await denied(f.lookup());assert.equal(f.writes.length,0);
    assert.ok(f.reads.every(p=>p.startsWith('users/')));assert.equal(lookupAudits(f).length,0);
  }
});
test('assignment status rejects invalid incident or corrupt current grant/receipts rather than exposing version or repairing state',async()=>{
  for(const mutate of [f=>f.docs.delete(f.path),f=>f.docs.get(f.path).completion.state='completed',
    f=>f.docs.get(f.path).payload.reviewed_by='forged',f=>f.docs.delete('employeeFieldSubmissionAudits/'+'1'.repeat(64)),
    f=>grant(f).version++,f=>grant(f).extra='sensitive',f=>entries(f,'incidentReviewerOperations')[0][1].target.linkVersion++,
    f=>entries(f,'incidentReviewerAudits')[0][1].adminHash='0'.repeat(64),
    f=>entries(f,'incidentReviewerAudits')[0][1].createdAt.nanoseconds++]){
    const f=statusFixture();await f.execute();mutate(f);const before=clone([...f.docs]);
    await denied(f.lookup());assert.deepEqual([...f.docs],before);assert.equal(f.writes.length,3);assert.equal(lookupAudits(f).length,0);
  }
});
test('assignment status never releases a response on audit commit failure or collision and suppresses provider details',async()=>{
  const f=statusFixture(),before=clone([...f.docs]);f.failCommit();await denied(f.lookup());assert.deepEqual([...f.docs],before);
  const c=statusFixture();const same=createIncidentReviewerStatusAccess({...c.statusOptions,newAuditId:()=> 'a'.repeat(64)});
  await same.getStatus(c.statusBody,c.session);const saved=clone([...c.docs]);
  await denied(same.getStatus(c.statusBody,c.session));assert.deepEqual([...c.docs],saved);assert.equal(lookupAudits(c).length,1);
  for(const newAuditId of [()=> 'sensitive/path',()=>{throw Error('sensitive token');}]){
    const g=statusFixture(),service=createIncidentReviewerStatusAccess({...g.statusOptions,newAuditId});
    await denied(service.getStatus(g.statusBody,g.session));assert.equal(g.reads.length,0);assert.equal(g.writes.length,0);
  }
  const x=statusFixture();assert.throws(()=>createIncidentReviewerStatusAccess({...x.statusOptions,requireAdmin:()=>true}),/^Error: INCIDENT_REVIEWER_ACCESS_DENIED$/);
});
test('assignment status transaction retry rereads grant state and live Admin authority without duplicate view audits',async()=>{
  const deniedRetry=statusFixture();deniedRetry.retry(()=>deniedRetry.auths.get('admin-1').disabled=true);
  await denied(deniedRetry.lookup());assert.equal(deniedRetry.writes.length,0);
  const late=statusFixture();late.authHook((uid,n)=>{if(uid==='admin-1'&&n>1)late.auths.get(uid).disabled=true;});
  await denied(late.lookup());assert.equal(late.writes.length,0);
  const f=statusFixture(),revoked=statusFixture();await f.execute();await revoked.execute();await revoked.execute(revoke);
  const updated=[...revoked.docs].filter(([p])=>/^incidentReviewer(?:Grants|Operations|Audits)\//.test(p));
  f.retry(()=>{for(const [p,row] of updated)f.docs.set(p,clone(row));});
  assert.equal((await f.lookup()).state,'revoked');assert.equal(lookupAudits(f).length,1);assert.equal(f.writes.length,4);
  assert.equal(lookupAudits(f)[0][1].version,2);
});
test('assignment status copies exact selectors/session and never provides incident contents or self-grant authority',async()=>{
  const f=statusFixture();let first=true;f.authHook(()=>{if(!first)return;first=false;
    f.statusBody.projectId='other';f.session.auth.uid='other';f.session.auth.token.firebase.second_factor_identifier='other';});
  assert.equal((await f.status.getStatus(f.statusBody,f.session)).state,'absent');assert.equal(lookupAudits(f).length,1);
  const g=statusFixture();let reads=0;const hostile={...g.statusBody};Object.defineProperty(hostile,'reviewerUid',{enumerable:true,get(){reads++;throw Error('private');}});
  await denied(g.status.getStatus(hostile,g.session));assert.equal(reads,0);
  for(const patch of [{actorUid:'forged'},{expectedVersion:0},{action:'grant'},{auditId:'forged'},{reviewerUid:'../private'},{submissionId:'../private'}])await denied(g.lookup(patch));
  const own=await g.lookup({reviewerUid:'admin-1'});assert.deepEqual(Object.keys(own),['state','version','correlationId']);
  await denied(g.execute({reviewerUid:'admin-1'}));assert.equal(entries(g,'incidentReviewerGrants').length,0);
  await readDenied(g.history.get({projectId:g.body.projectId,submissionId:g.body.submissionId},'admin-1'));
});
test('assignment status version feeds existing explicit CAS mutation without granting authority or bypassing concurrent change',async()=>{
  const f=statusFixture(),before=await f.lookup();assert.equal(before.version,0);assert.equal(entries(f,'incidentReviewerGrants').length,0);
  await f.execute();const writes=f.writes.length;
  await denied(f.execute({expectedVersion:before.version,idempotencyKey:'stale-version-key'}));assert.equal(f.writes.length,writes);
  const current=await f.lookup();assert.equal(current.version,1);
  await f.execute({...revoke,expectedVersion:current.version});assert.equal(grant(f).state,'revoked');
  const ordinary={auth:{uid:'auth-1',token:{...f.session.auth.token,email:'auth-1@example.invalid'}}};
  await denied(f.service.execute({...f.body,expectedVersion:2,idempotencyKey:'ordinary-status-key'},ordinary));assert.equal(grant(f).version,2);
});
test('assignment status is recorded grant state not effective access and still permits explicit revocation of an ineligible reviewer',async()=>{
  const f=statusFixture();await f.execute();
  f.docs.get('employeeIdentityLinks/auth-2').version=4;f.docs.get('employeeIdentityClaims/employee-2').version=4;
  f.auths.get('auth-2').disabled=true;
  const state=await f.lookup();assert.equal(state.state,'active');assert.equal(state.version,1);
  await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
  await f.execute({...revoke,expectedVersion:state.version});assert.equal((await f.lookup()).state,'revoked');
});

test('fresh-MFA Admin designation, actual history access, revoke and reviewed regrant are incident-specific atomic audited transitions',async()=>{
  const f=fixture();await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
  assert.deepEqual(await f.execute(),{status:'recorded',action:'grant',version:1,correlationId:'correlation-123'});
  assert.equal(f.writes.length,3);assert.equal(grant(f).state,'active');
  assert.equal((await f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2')).formKey,'incident-report');
  await f.execute(revoke);assert.equal(grant(f).state,'revoked');assert.equal(f.writes.length,6);
  await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
  await f.execute({expectedVersion:2,idempotencyKey:'reviewer-regrant-3'});assert.equal(grant(f).version,3);assert.equal(f.writes.length,9);
  const audit=entries(f,'incidentReviewerAudits')[0][1];
  assert.doesNotMatch(JSON.stringify(audit),/auth-2|admin-1|example.invalid|factor-1|Initial synthetic|reviewer-grant-1/);
  for(const key of ['adminHash','reviewerHash','projectHash','incidentHash','targetHash'])assert.match(audit[key],/^[a-f0-9]{64}$/);
  assert.equal(entries(f,'incidentReviewerOperations').length,3);assert.equal(entries(f,'incidentReviewerGrants').length,1);
});

test('exact historical replay is read-only and cannot resurrect revoked access; mismatched replay, schema injection and self-grant deny',async()=>{
  const f=fixture(),first=await f.execute();await f.execute(revoke);const before=clone([...f.docs]);
  assert.deepEqual(await f.execute(),first);assert.equal(grant(f).state,'revoked');assert.deepEqual([...f.docs],before);
  for(const patch of [{correlationId:'other-correlation'},{action:'revoke'},{expectedVersion:1},{reviewerUid:'auth-1'},
    {projectId:'other-project'},{submissionId:'s_'+'0'.repeat(64)},{extra:true},{expectedVersion:Number.MAX_SAFE_INTEGER},
    {reviewerUid:'admin-1',idempotencyKey:'self-grant-key-1'}])await denied(f.execute(patch));
  assert.deepEqual([...f.docs],before);
  const s=fixture();let invoked=false;const hostile={...s.session.auth.token};Object.defineProperty(hostile,'firebase',{enumerable:true,get(){invoked=true;throw Error('sensitive');}});
  await denied(s.service.execute(s.body,{auth:{uid:'admin-1',token:hostile}}));assert.equal(invoked,false);assert.equal(s.writes.length,0);
});

test('actual P9 live Admin/enrollment/token policy denies Office, self authority, stale/revoked MFA and account drift without writes',async()=>{
  for(const mutate of [f=>{f.docs.get('users/admin-1').role='office';f.docs.get('users/admin-1').accessLevel='office';},
    f=>f.docs.get('users/admin-1').disabled=true,f=>f.docs.get('users/admin-1').accountState='pending',
    f=>f.docs.get('users/admin-1').email='other@example.invalid',f=>f.docs.get('users/admin-1').factorOperationLock={operationId:'pending'},
    f=>f.auths.get('admin-1').disabled=true,f=>f.auths.get('admin-1').emailVerified=false,f=>f.auths.get('admin-1').uid='other',
    f=>f.auths.get('admin-1').tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.auths.get('admin-1').multiFactor.enrolledFactors=[],f=>f.session.auth.token.auth_time=699,
    f=>f.session.auth.token.firebase.second_factor_identifier='missing-factor',f=>delete f.session.auth.token.firebase]){
    const f=fixture();mutate(f);await denied(f.execute());assert.equal(f.writes.length,0);assert.equal(entries(f,'incidentReviewerGrants').length,0);
  }
  const f=fixture();f.authHook((uid,n)=>{if(uid==='admin-1'&&n>1)f.auths.get(uid).disabled=true;});await denied(f.execute());assert.equal(f.writes.length,0);
  const r=fixture();r.retry(()=>r.auths.get('admin-1').multiFactor.enrolledFactors=[]);await denied(r.execute());assert.equal(r.writes.length,0);
});

test('grant target requires current canonical linked identity, unique employee and exact UID project plus authoritative incident receipts',async()=>{
  for(const mutate of [f=>f.auths.get('auth-2').disabled=true,f=>f.docs.get('employeeIdentityLinks/auth-2').state='revoked',
    f=>f.docs.get('employeeIdentityClaims/employee-2').authUid='other',f=>f.docs.set('employees/duplicate',{emailCanonical:'auth-2@example.invalid'}),
    f=>f.docs.get('projects/project-1').memberUids=['auth-1'],f=>f.docs.get('projects/project-1').status='pending',
    f=>f.docs.get(f.path).completion.state='completed',f=>f.docs.get(f.path).payload.incident_description='',
    f=>f.docs.get(f.path).payload.reviewed_by='forged',f=>f.docs.delete('employeeFieldSubmissionAudits/'+'1'.repeat(64)),
    f=>f.docs.get('employeeFieldSubmissionOperations/'+'1'.repeat(64)).createdAt.nanoseconds++]){
    const f=fixture();mutate(f);await denied(f.execute());assert.equal(f.writes.length,0);
  }
});

test('missing/corrupt reviewer grant, operation and audit fail closed, including nanosecond drift and extra fields',async()=>{
  for(const mutate of [f=>entries(f,'incidentReviewerGrants').forEach(([p])=>f.docs.delete(p)),
    f=>grant(f).reviewerUid='auth-1',f=>grant(f).version++,f=>grant(f).extra=true,
    f=>entries(f,'incidentReviewerOperations')[0][1].target.linkVersion++,
    f=>entries(f,'incidentReviewerOperations')[0][1].request.reviewerUid='auth-1',
    f=>entries(f,'incidentReviewerOperations')[0][1].result.version++,
    f=>entries(f,'incidentReviewerAudits')[0][1].adminHash='0'.repeat(64),
    f=>entries(f,'incidentReviewerAudits')[0][1].createdAt.nanoseconds++,
    f=>f.docs.delete(entries(f,'incidentReviewerAudits')[0][0])]){
    const f=fixture();await f.execute();mutate(f);const before=clone([...f.docs]);
    await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
    await denied(f.execute());assert.deepEqual([...f.docs],before);assert.equal(f.writes.length,3);
  }
});

test('revocation works after target becomes ineligible; link-version drift invalidates reads and fresh identity is required to regrant',async()=>{
  const f=fixture();await f.execute();
  f.docs.get('employeeIdentityLinks/auth-2').version=4;f.docs.get('employeeIdentityClaims/employee-2').version=4;
  await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
  f.auths.get('auth-2').disabled=true;await f.execute(revoke);assert.equal(grant(f).state,'revoked');
  await denied(f.execute({expectedVersion:2,idempotencyKey:'reviewer-regrant-3'}));
  assert.equal(f.writes.length,6);
});

test('atomic commit failure leaves no partial grant/operation/audit; conflicting concurrent first grants have one winner',async()=>{
  const f=fixture(),before=clone([...f.docs]);f.failCommit();await denied(f.execute());assert.deepEqual([...f.docs],before);
  const c=fixture(),results=await Promise.allSettled([c.execute(),c.execute({idempotencyKey:'competing-key-2'})]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(c.writes.length,3);
  assert.equal(entries(c,'incidentReviewerOperations').length,1);assert.equal(entries(c,'incidentReviewerAudits').length,1);
  const r=fixture();r.retry(()=>r.docs.get('projects/project-1').memberUids=['auth-1']);await denied(r.execute());assert.equal(r.writes.length,0);
});

test('Admin reviewer has no implicit incident access or self-grant; another Admin may designate it without exposing credentials',async()=>{
  const f=fixture();Object.assign(f.docs.get('users/auth-2'),{role:'admin',accessLevel:'admin'});
  Object.assign(f.auths.get('auth-2'),{tokensValidAfterTime:new Date(900000).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}});
  const own={auth:{uid:'auth-2',token:{...f.session.auth.token,email:'auth-2@example.invalid'}}};
  await readDenied(f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2'));
  await denied(f.service.execute(f.body,own));assert.equal(f.writes.length,0);
  await f.execute();assert.equal((await f.history.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-2')).formKey,'incident-report');
});

test('caller mutation after first await cannot alter copied identity, MFA evidence or incident selectors',async()=>{
  const f=fixture();let changed=false;
  f.authHook(()=>{if(changed)return;changed=true;f.body.reviewerUid='admin-1';f.body.projectId='other';
    f.session.auth.uid='other';f.session.auth.token.firebase.second_factor_identifier='other';});
  await f.execute();assert.equal(grant(f).reviewerUid,'auth-2');assert.equal(grant(f).projectId,'project-1');
  assert.equal(grant(f).changedBy,'admin-1');
});

test('fixed production composition rejects authority/parser overrides and uses captured strict timestamp representation',async()=>{
  const {createIncidentReviewerProductionBinding:bind}=require('../functions/incident-reviewer-production-binding');
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const f=fixture();
  const db={...f.options.db,runTransaction:(callback,options)=>f.options.db.runTransaction(tx=>callback({...tx,get:async ref=>{
    const snap=await tx.get(ref);if(!ref.path||!snap.exists)return snap;
    return {...snap,data:()=>{const data=snap.data();if(data.createdAt)data.createdAt=new Timestamp(data.createdAt.seconds,data.createdAt.nanoseconds);return data;}};
  }}),options)};
  const options={db,authApi:f.options.authApi,Timestamp,FieldValue,now:f.options.now},bound=bind(options);
  assert.ok(Object.isFrozen(bound));assert.deepEqual(Object.keys(bound),['execute','get']);
  assert.equal((await bound.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-1')).formKey,'incident-report');
  const plain=bind({...options,db:f.options.db});await readDenied(plain.get({projectId:f.body.projectId,submissionId:f.body.submissionId},'auth-1'));
  for(const key of ['readTimestamp','readIncidentReviewerDecision','requireAdmin','serverTimestamp'])
    assert.throws(()=>bind({...options,[key]:()=>true}),/^Error: INCIDENT_REVIEWER_BINDING_DENIED$/);
});

function sessionFixture(){
  const f=fixture();
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  for(const user of f.auths.values())user.tokensValidAfterTime=new Date(900000).toISOString();
  const db={...f.options.db,runTransaction:(callback,options)=>f.options.db.runTransaction(tx=>callback({...tx,get:async ref=>{
    const snap=await tx.get(ref);if(!ref.path||!snap.exists)return snap;
    return {...snap,data:()=>{const data=snap.data();if(data.createdAt)data.createdAt=new Timestamp(data.createdAt.seconds,data.createdAt.nanoseconds);return data;}};
  }}),options)};
  const {createLinkedFieldSessionService}=require('../functions/linked-field-session-service');
  const config={db,authApi:f.options.authApi,Timestamp,FieldValue,now:f.options.now,readActivationMode:()=> 'enabled'};
  const token={email:'auth-1@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200};
  const request={auth:{uid:'auth-1',token},data:{projectId:f.body.projectId,submissionId:f.body.submissionId}};
  return {...f,config,request,make:patch=>createLinkedFieldSessionService({...config,...patch})};
}

test('assignment status session denies anonymous/disabled paths before body/backend and rejects authority overrides',async()=>{
  const {createIncidentReviewerStatusSession:create}=require('../functions/incident-reviewer-status-session');
  const f=sessionFixture();let bodyReads=0,backendReads=0;
  const request={auth:{uid:'admin-1',token:{...f.session.auth.token,exp:1200}}};
  Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;throw Error('private body');}});
  const db=new Proxy({},{get(){backendReads++;throw Error('private backend');}});
  for(const mode of [undefined,'disabled','ENABLED']){
    const service=create({...f.config,db,readActivationMode:()=>mode});
    await assert.rejects(service.getStatus(request),e=>e.code==='failed-precondition');
    await assert.rejects(service.getStatus({}),e=>e.code==='unauthenticated');
  }
  assert.equal(bodyReads,0);assert.equal(backendReads,0);assert.equal(f.writes.length,0);
  for(const field of ['newAuditId','requireAdmin','readTimestamp'])assert.throws(()=>create({...f.config,[field]:()=>true}),/INCIDENT_REVIEWER_ACCESS_DENIED/);
});
test('assignment status session and browser controller compose with actual Admin policy/audit then clear on revoked live session',async()=>{
  const {createIncidentReviewerStatusSession:create}=require('../functions/incident-reviewer-status-session');
  const source=fs.readFileSync(new URL('../assets/js/incident-reviewer-status-controller.js',import.meta.url),'utf8');
  const browser=new Function(source.replace('export function','function')+';return createIncidentReviewerStatusController;')();
  const f=sessionFixture(),service=create(f.config),auth={uid:'admin-1',token:{...f.session.auth.token,exp:1200}};
  const request=Object.fromEntries(['projectId','submissionId','reviewerUid','correlationId'].map(k=>[k,f.body[k]]));
  let view=null,calls=0;
  const controller=browser({lookupStatus:async data=>{calls++;return {data:await service.getStatus({auth,data})};},
    getContext:()=>({actorUid:'admin-1',projectId:'project-1'}),readActivationMode:()=> 'enabled',render:r=>{view=r;},clear:()=>{view=null;}});
  assert.equal((await controller.load(request)).status,'loaded');assert.deepEqual(view,{state:'absent',version:0,correlationId:f.body.correlationId});
  assert.equal(lookupAudits(f).length,1);assert.equal(entries(f,'incidentReviewerGrants').length,0);
  f.auths.get('admin-1').tokensValidAfterTime=new Date(999000).toISOString();
  assert.equal((await controller.load(request)).status,'denied');assert.equal(view,null);assert.equal(calls,2);assert.equal(lookupAudits(f).length,1);
  const expired=create({...f.config,now:()=>1200});
  await assert.rejects(expired.getStatus({auth,data:request}),e=>e.code==='permission-denied');assert.equal(lookupAudits(f).length,1);
  assert.doesNotMatch(source,/changeReviewer|grant\(|innerHTML|localStorage|sessionStorage|fetch\(/);
});

test('unwired session boundary remains disabled before body/backend dependencies and suppresses arbitrary provider error text',async()=>{
  const f=sessionFixture();let touched=false;
  const request={auth:f.request.auth};Object.defineProperty(request,'data',{enumerable:true,get(){touched=true;throw Error('private incident');}});
  for(const mode of [undefined,null,'disabled','ENABLE',''])for(const method of ['getRecord','changeReviewer']){
    const service=f.make({readActivationMode:()=>mode});
    await assert.rejects(service[method](request),e=>e.code==='failed-precondition'&&e.message==='Employee-link state is not eligible.');
  }
  assert.equal(touched,false);assert.equal(f.reads.length,0);assert.equal(f.writes.length,0);
  await assert.rejects(f.make().getRecord({data:f.request.data}),e=>e.code==='unauthenticated'&&e.message==='Authentication required.');
  for(const code of ['permission-denied','failed-precondition','internal',{toString(){throw Error('sensitive');}}]){
    const service=f.make({readActivationMode:()=>{throw Object.assign(Error('secret email/token/path'),{code});}});
    await assert.rejects(service.getRecord(f.request),e=>!e.message.includes('secret')&&!e.message.includes('sensitive'));
  }
  const trap=f.make({readActivationMode:()=>{throw new Proxy({}, {getOwnPropertyDescriptor(){throw Error('secret token/path');}});}});
  await assert.rejects(trap.getRecord(f.request),e=>e.code==='internal'&&e.message==='Employee-link operation failed.');
});

test('actual history session boundary uses server UID and transaction-time live token identity/revocation without additional Auth reads',async()=>{
  const f=sessionFixture();let reads=0;const service=f.make({authApi:{getUser:async uid=>{reads++;return f.options.authApi.getUser(uid);}}});
  assert.equal((await service.getRecord(f.request)).formKey,'incident-report');assert.equal(reads,1);assert.equal(f.writes.length,0);
  for(const field of ['actorUid','role','reviewerDecision','token','auth'])
    await assert.rejects(service.getRecord({...f.request,data:{...f.request.data,[field]:'forged'}}),e=>e.code==='permission-denied');
  for(const change of [f=>f.request.auth.token.email='other@example.invalid',f=>f.request.auth.token.email_verified=false,
    f=>f.request.auth.token.auth_time=899,f=>f.request.auth.token.exp=1000,f=>f.request.auth.token.iat=1031,
    f=>f.request.auth.token.auth_time=1031,f=>f.request.auth.token.iat=989,f=>f.request.auth.token.exp=994,
    f=>f.auths.get('auth-1').tokensValidAfterTime='invalid',f=>f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString()]){
    const f=sessionFixture();change(f);await assert.rejects(f.make().getRecord(f.request),e=>e.code==='permission-denied');assert.equal(f.writes.length,0);
  }
  const r=sessionFixture();r.retry(()=>r.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString());
  await assert.rejects(r.make().getRecord(r.request),e=>e.code==='permission-denied');assert.equal(r.writes.length,0);
});

test('session-bound Admin changes reach actual fresh-MFA designation while copied contexts resist caller mutation',async()=>{
  const f=sessionFixture(),request={auth:{uid:'admin-1',token:{...f.session.auth.token,exp:1200}},data:{...f.body}};
  f.authHook(()=>{request.auth.uid='other';request.auth.token.email='other@example.invalid';request.data.reviewerUid='admin-1';});
  assert.deepEqual(await f.make().changeReviewer(request),{status:'recorded',action:'grant',version:1,correlationId:'correlation-123'});
  assert.equal(grant(f).changedBy,'admin-1');assert.equal(grant(f).reviewerUid,'auth-2');assert.equal(f.writes.length,3);
  const s=sessionFixture();await assert.rejects(s.make().changeReviewer({auth:s.request.auth,data:s.body}),e=>e.code==='permission-denied');
  assert.equal(s.writes.length,0);
});

test('actual unwired controller composes with session service and history reader; revoked session clears the displayed incident',async()=>{
  const source=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
  const createController=vm.runInThisContext('(()=>{'+source.replace('export function','function')+';return createLinkedFieldHistoryController;})()',
    {timeout:200});
  const f=sessionFixture(),service=f.make(),shown=[],selectors=[];
  const controller=createController({getContext:()=>({actorUid:'auth-1',projectId:f.body.projectId}),
    readRecord:async data=>{selectors.push(data);return service.getRecord({auth:f.request.auth,data});},
    render:view=>shown.push(view),clear:()=>{shown.length=0;}});
  assert.equal((await controller.load(f.body.submissionId)).status,'loaded');
  assert.deepEqual(Object.keys(selectors[0]),['projectId','submissionId']);
  assert.equal(shown[0].documentData.incident_description,'Initial synthetic report');
  f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString();
  assert.equal((await controller.load(f.body.submissionId)).status,'denied');assert.equal(shown.length,0);assert.equal(f.writes.length,0);
  for(const file of ['../functions/index.js','../functions-employee-link/index.js','../projects.html'])
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/linked-field-session-service/);
});

function candidateRoutes(f){
  const {createLinkedFieldCallableCandidate}=require('../functions/linked-field-callable-candidate');
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  // Model the store's commit-time server-timestamp transform. The strict SDK
  // timestamp reader remains unchanged; cloned FieldValue sentinels are not
  // valid persisted timestamps and must not be treated as such by the model.
  const materialize=value=>value instanceof f.config.FieldValue?{seconds:1000,nanoseconds:123}:
    Array.isArray(value)?value.map(materialize):value&&typeof value==='object'?
      Object.fromEntries(Object.entries(value).map(([k,v])=>[k,materialize(v)])):value;
  const db={...f.config.db,runTransaction:(callback,options)=>f.config.db.runTransaction(tx=>callback({...tx,
    get:async ref=>{const row=await tx.get(ref);if(!ref.path||!row.exists)return row;
      return {...row,data:()=>{const data=row.data();
        if(data.updatedAt)data.updatedAt=new f.config.Timestamp(data.updatedAt.seconds,data.updatedAt.nanoseconds);
        return data;}};},
    create:(ref,value)=>tx.create(ref,materialize(value)),set:(ref,value)=>tx.set(ref,materialize(value))}),options)};
  return createLinkedFieldCallableCandidate({...f.config,db,onCall:(_options,callback)=>callback,HttpsError,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
}

test('candidate callable composes actual session and history policies with exact server identity and no browser authority',async()=>{
  const f=sessionFixture(),routes=candidateRoutes(f),read=routes.getLinkedEmployeeFieldRecordV1;
  assert.equal((await read(f.request)).documentData.incident_description,'Initial synthetic report');
  for(const data of [{...f.request.data,actorUid:'admin-1'},{...f.request.data,auth:f.request.auth},
    {...f.request.data,reviewerDecision:{allowed:true}}, {...f.request.data,projectId:'other-project'}])
    await assert.rejects(read({...f.request,data}),e=>e.code==='permission-denied');
  const revoked=sessionFixture();revoked.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString();
  await assert.rejects(candidateRoutes(revoked).getLinkedEmployeeFieldRecordV1(revoked.request),e=>e.code==='permission-denied');
  assert.equal(f.writes.length,0);assert.equal(revoked.writes.length,0);
});

test('candidate callable reviewer lifecycle keeps actual current Admin MFA incident scope and nonresurrecting replay',async()=>{
  const f=sessionFixture(),routes=candidateRoutes(f);
  const adminAuth={uid:'admin-1',token:{...f.session.auth.token,exp:1200}},request={auth:adminAuth,data:{...f.body}};
  const reviewer={auth:{uid:'auth-2',token:{...f.request.auth.token,email:'auth-2@example.invalid'}},data:f.request.data};
  await assert.rejects(routes.getLinkedEmployeeFieldRecordV1(reviewer),e=>e.code==='permission-denied');
  assert.equal((await routes.changeIncidentReviewerV1(request)).action,'grant');
  assert.equal((await routes.getLinkedEmployeeFieldRecordV1(reviewer)).formKey,'incident-report');
  const revoke={auth:adminAuth,data:{...f.body,action:'revoke',expectedVersion:1,idempotencyKey:'revoke-candidate-123'}};
  assert.equal((await routes.changeIncidentReviewerV1(revoke)).action,'revoke');
  await assert.rejects(routes.getLinkedEmployeeFieldRecordV1(reviewer),e=>e.code==='permission-denied');
  assert.equal((await routes.changeIncidentReviewerV1(request)).action,'grant');
  assert.equal(grant(f).state,'revoked');
  await assert.rejects(routes.getLinkedEmployeeFieldRecordV1(reviewer),e=>e.code==='permission-denied');
});

test('candidate callable rejects ordinary users missing current MFA and self-designation before any reviewer write',async()=>{
  for(const mode of ['ordinary','no-mfa','self']){
    const f=sessionFixture(),routes=candidateRoutes(f);
    const auth=mode==='ordinary'?f.request.auth:{uid:'admin-1',token:{...f.session.auth.token,exp:1200}};
    if(mode==='no-mfa')delete auth.token.firebase;
    const data=mode==='self'?{...f.body,reviewerUid:'admin-1'}:f.body;
    await assert.rejects(routes.changeIncidentReviewerV1({auth,data}),e=>e.code==='permission-denied');
    assert.equal(f.writes.length,0);
  }
});

test('browser callable composition reaches actual candidate session and history then clears after live-session revocation',async()=>{
  const controller=fs.readFileSync(new URL('../assets/js/linked-field-history-controller.js',import.meta.url),'utf8');
  const browser=fs.readFileSync(new URL('../assets/js/linked-field-history-browser-composition.js',import.meta.url),'utf8');
  const create=new Function(controller.replace('export function','function')+'\n'+browser.replace(/^import[^\n]*\n/,'').replace('export function','function')+
    ';return createLinkedFieldHistoryBrowserComposition;')();
  const f=sessionFixture(),routes=candidateRoutes(f),shown=[],calls=[];
  const api=create({callables:{getLinkedEmployeeFieldRecordV1:async data=>{calls.push(data);
    return {data:await routes.getLinkedEmployeeFieldRecordV1({auth:f.request.auth,data})};},
    changeIncidentReviewerV1:async data=>({data:await routes.changeIncidentReviewerV1({auth:f.request.auth,data})})},
    getContext:()=>({actorUid:'auth-1',projectId:f.body.projectId}),render:view=>shown.push(view),clear:()=>{shown.length=0;},readActivationMode:()=> 'enabled'});
  assert.equal((await api.load(f.body.submissionId)).status,'loaded');assert.equal(shown[0].formKey,'incident-report');
  assert.deepEqual(Object.keys(calls[0]),['projectId','submissionId']);
  f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString();
  assert.equal((await api.load(f.body.submissionId)).status,'denied');assert.equal(shown.length,0);assert.equal(f.writes.length,0);
});
