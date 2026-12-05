import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {historyFixture} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldHistoryTransaction:create}=require('../functions/linked-field-history-transaction');
const {snapshotLinkedFieldAuth:authHash,snapshotLinkedFieldEmployee:employeeHash}=require('../functions/linked-field-snapshot-providers');
function fixture(){
  const docs=new Map(),auths=new Map();
  for(const uid of ['auth-1','auth-2']){
    const employeeId=uid==='auth-1'?'employee-1':'employee-2';
    const auth={uid,email:uid+'@example.invalid',emailVerified:true,disabled:false};auths.set(uid,auth);
    const employee={id:employeeId,emailCanonical:auth.email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:auth.email,employeeId,intakeId:'',state:'active',version:3,
      authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:3};
    docs.set('users/'+uid,{uid,email:auth.email,accountState:'active',disabled:false});docs.set('employees/'+employeeId,employee);
    docs.set('employeeIdentityLinks/'+uid,link);docs.set('employeeIdentityClaims/'+employeeId,
      Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
  }
  docs.set('projects/project-1',{status:'active',memberUids:['auth-1','auth-2'],foremanUids:[]});
  const f=historyFixture(),path='projects/project-1/fieldForms/'+f.request.submissionId;docs.set(path,f.record);
  const r=f.record,version='linked-field-submission-v1',hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
  const common={schemaVersion:r.schemaVersion,operationId:r.operationId,requestFingerprint:r.requestFingerprint,correlationId:r.correlationId,createdAt:r.createdAt};
  docs.set('employeeFieldSubmissionOperations/'+r.operationId,{...common,binding:r.binding,completion:r.completion,
    result:{status:r.completion.state,submissionId:f.request.submissionId,correlationId:r.correlationId}});
  docs.set('employeeFieldSubmissionAudits/'+r.operationId,{...common,event:'field-submission-created',result:r.completion.state,
    completionPolicyVersion:r.completion.policyVersion,actorHash:hash([version,'actor',r.binding.authUid]),
    employeeHash:hash([version,'employee',r.binding.employeeId]),projectHash:hash([version,'project',r.binding.projectId]),
    bindingHash:hash(r.binding),submissionId:f.request.submissionId});
  const counts={authReads:0,attempts:0,writes:0},reads=[];let retry,delay;
  const db={doc:path=>({path}),collection:collection=>({where:(field,op,value)=>({limit:cap=>({collection,field,op,value,cap})})}),
    runTransaction:async(callback,options)=>{
      assert.deepEqual(options,{maxAttempts:3});let result;
      for(let i=0;i<3;i++){
        counts.attempts++;
        result=await callback({get:async ref=>{
          if(delay){const hook=delay;delay=null;await hook();}
          if(ref.path){reads.push(ref.path);return {exists:docs.has(ref.path),data:()=>structuredClone(docs.get(ref.path))};}
          assert.equal(ref.op,'==');assert.equal(ref.cap,2);
          return {size:[...docs].filter(([p,r])=>p.startsWith(ref.collection+'/')&&r[ref.field]===ref.value).slice(0,2).length};
        },create(){counts.writes++;throw Error('WRITE_DENIED');},set(){counts.writes++;throw Error('WRITE_DENIED');},update(){counts.writes++;throw Error('WRITE_DENIED');}});
        if(retry){const hook=retry;retry=null;hook();continue;}return result;
      }return result;
    }};
  const options={db,authApi:{getUser:async uid=>{counts.authReads++;return structuredClone(auths.get(uid));}},readTimestamp:x=>({...x}),readIncidentReviewerDecision:null};
  return {docs,auths,counts,reads,path,request:f.request,options,make:provider=>create({...options,readIncidentReviewerDecision:provider??null}),
    retry:hook=>{retry=hook;},delay:hook=>{delay=hook;}};
}
const denied=p=>assert.rejects(p,/^Error: LINKED_FIELD_READ_DENIED$/);

test('actual read transaction reuses canonical facts/snapshots and exact document reads with no writes or client facts',async()=>{
  const f=fixture(),before=structuredClone([...f.docs]);const view=await f.make().get(f.request,'auth-1');
  assert.equal(view.formKey,'incident-report');assert.equal(view.documentData.incident_description,'Initial synthetic report');
  assert.equal(f.counts.authReads,1);assert.equal(f.counts.writes,0);assert.deepEqual([...f.docs],before);
  assert.equal(f.reads[0],f.path);assert.ok(f.reads.every(p=>/^(users|employees|employeeIdentityLinks|employeeIdentityClaims|projects|employeeFieldSubmissionOperations|employeeFieldSubmissionAudits)\//.test(p)));
  for(const extra of ['email','role','reviewerDecision','actorUid'])await denied(f.make().get({...f.request,[extra]:'forged'},'auth-1'));
});
test('incident reviewer provider is absent-by-default, record-bound and re-evaluated; membership/role never manufactures a grant',async()=>{
  const f=fixture();await denied(f.make().get(f.request,'auth-2'));
  let allowed=true,calls=0;
  const adapter=f.make(async(selector,tx)=>{
    calls++;assert.ok(Object.isFrozen(selector));assert.equal(selector.actorUid,'auth-2');assert.equal(selector.submissionId,f.request.submissionId);
    assert.equal(typeof tx.get,'function');return {allowed,...selector};
  });
  assert.equal((await adapter.get(f.request,'auth-2')).formKey,'incident-report');allowed=false;
  await denied(adapter.get(f.request,'auth-2'));assert.equal(calls,2);
  await denied(f.make(async selector=>({allowed:true,...selector,actorUid:'other'})).get(f.request,'auth-2'));
  await denied(f.make(async()=>{throw Error('sensitive provider/token');}).get(f.request,'auth-2'));
  assert.equal(f.counts.writes,0);
});
test('read retries re-read Auth, identity/uniqueness/project and current reviewer state rather than caching earlier access',async()=>{
  for(const change of [f=>f.auths.get('auth-1').disabled=true,f=>f.docs.get('projects/project-1').memberUids=[],
    f=>f.docs.get('employeeIdentityLinks/auth-1').state='revoked',f=>f.docs.set('employees/duplicate',{emailCanonical:'auth-1@example.invalid'})]){
    const f=fixture();f.retry(()=>change(f));await denied(f.make().get(f.request,'auth-1'));
    assert.equal(f.counts.attempts,2);assert.equal(f.counts.authReads,2);assert.equal(f.counts.writes,0);
  }
  const f=fixture();let allowed=true,calls=0;f.retry(()=>{allowed=false;});
  await denied(f.make(async selector=>{calls++;return {allowed,...selector};}).get(f.request,'auth-2'));assert.equal(calls,2);
});
test('selector copy survives asynchronous caller mutation; cross-project, missing and malformed records deny with fixed errors',async()=>{
  const f=fixture(),request={...f.request};f.delay(()=>{request.projectId='other';request.submissionId='s_'+'0'.repeat(64);});
  assert.equal((await f.make().get(request,'auth-1')).id,f.request.submissionId);
  await denied(f.make().get({...f.request,projectId:'other'},'auth-1'));
  f.docs.delete(f.path);await denied(f.make().get(f.request,'auth-1'));
  assert.equal(f.counts.writes,0);
  assert.throws(()=>create({...f.options,normalizeProject:()=>({active:true})}),/LINKED_FIELD_READ_DENIED/);
});

test('browser-forged submission without authoritative trio, corrupt receipt/binding/audit and timestamp drift deny without repair',async()=>{
  const op='employeeFieldSubmissionOperations/'+'1'.repeat(64),audit='employeeFieldSubmissionAudits/'+'1'.repeat(64);
  for(const mutate of [f=>f.docs.delete(op),f=>f.docs.delete(audit),f=>f.docs.get(op).result.status='approved',
    f=>f.docs.get(op).binding={...f.docs.get(op).binding,authUid:'other'},
    f=>f.docs.get(audit).actorHash='0'.repeat(64),f=>f.docs.get(audit).extra=true,
    f=>f.docs.get(audit).createdAt={seconds:100,nanoseconds:123456790},
    f=>f.docs.get(f.path).requestFingerprint='0'.repeat(64)]){
    const f=fixture();mutate(f);const before=structuredClone([...f.docs]);await denied(f.make().get(f.request,'auth-1'));
    assert.equal(f.counts.writes,0);assert.deepEqual([...f.docs],before);
  }
});
