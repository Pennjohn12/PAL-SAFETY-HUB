import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url),root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
// Refuse unknown/external execution before loading this inactive local graph.
const seen=new Set();
function closure(path){
  if(seen.has(path))return;seen.add(path);const source=readFileSync(path,'utf8');
  for(const [,name]of source.matchAll(/require\(['"]([^'"]+)['"]\)/g)){
    if(name==='node:crypto')continue;assert.ok(name.startsWith('.'),name);
    closure(require.resolve(resolve(dirname(path),name)));
  }
}
closure(resolve(root,'functions/daily-safety-revision-service.js'));
const {createDailySafetyRevisionService:create}=require('../functions/daily-safety-revision-service.js');
const {assessDailySafetyRevisionSignoff:assessSignoff}=require('../functions/daily-safety-revision-signoff-policy.js');
const policyModule={exports:{}};
new Function('module','exports',buildLegacyIncidentCandidates().policy)(policyModule,policyModule.exports);
const canUseLegacyFieldForm=policyModule.exports.canUseLegacyFieldForm;
const unavailable={code:'permission-denied',message:'Daily safety revision is unavailable.'};
function setup(role='foreman'){
  const f=fixture();let mode='enabled',clock=1000;
  f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  f.auth.multiFactor={enrolledFactors:[{uid:'factor-1',factorId:'phone'}]};
  Object.assign(f.docs.get('users/auth-1'),{role,accessLevel:role});
  Object.assign(f.docs.get('projects/project-1'),{foremanUids:role==='foreman'?['auth-1']:[]});
  const original={formKey:'daily-safety-meeting',documentData:{items_discussed:'Original',supervisor_signature:'Supervisor',
    supervisor_date:'2026-10-31',signIns:[{row:1,printName:'Synthetic',signature:'Employee'}]}};
  const parentPath='projects/project-1/fieldForms/sheet-1';f.docs.set(parentPath,structuredClone(original));
  const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}};
  const options={...f.options,now:()=>clock,readActivationMode:()=>mode,canUseLegacyFieldForm};
  const make=overrides=>create({...options,...overrides});const service=make();
  const baseRequest=()=>({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
  const request=async()=>({auth,data:{...baseRequest().data,expectedParentFingerprint:(await service.getBase(baseRequest())).parentFingerprint,
    changes:{items_discussed:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}});
  const rows=()=>[...f.docs].filter(([p])=>p.includes('/fieldForms/r_')||p.startsWith('dailySafetyRevision'));
  return {...f,authRequest:auth,service,make,baseRequest,request,rows,original,parentPath,setMode:v=>mode=v,setClock:v=>clock=v};
}
test('eligible exact Foreman Office Admin get a signature-free base without writes',async()=>{
  for(const role of ['foreman','office','admin']){
    const f=setup(role),base=await f.service.getBase(f.baseRequest());
    assert.equal(base.documentData.supervisor_signature,'');assert.equal(base.documentData.signIns[0].signature,'');
    assert.equal(base.requiresFreshSignoff,true);assert.match(base.parentFingerprint,/^[a-f0-9]{64}$/);
    assert.deepEqual(f.docs.get(f.parentPath),f.original);assert.equal(f.rows().length,0);
  }
});
test('revision creates one atomic audited child preserving signed original and requiring fresh signoff',async()=>{
  const f=setup(),r=await f.request(),result=await f.service.createRevision(r);
  assert.equal(result.status,'awaiting-fresh-signoff');assert.equal(f.rows().length,3);assert.equal(f.counts().commits,1);
  const row=f.docs.get('projects/project-1/fieldForms/'+result.revisionId);
  assert.equal(row.documentData.items_discussed,'Revised');assert.equal(row.documentData.supervisor_signature,'');
  assert.equal(row.documentData.supervisor_date,'');assert.equal(row.documentData.signIns[0].signature,'');
  assert.deepEqual(f.docs.get(f.parentPath),f.original);
  assert.equal(new Set(f.rows().map(([,v])=>JSON.stringify(v.createdAt))).size,1);
  assert.equal(f.rows().find(([p])=>p.startsWith('dailySafetyRevisionAudits/'))[1].event,'daily-safety-revision-created');
});
test('exact replay and explicit read-only reconciliation add no writes',async()=>{
  const f=setup('office'),r=await f.request(),first=await f.service.createRevision(r);
  assert.deepEqual(await f.service.createRevision(r),first);assert.deepEqual(await f.service.reconcile(r),first);
  assert.equal(f.counts().commits,1);assert.equal(f.rows().length,3);
  f.docs.get('projects/project-1').memberUids=[];await assert.rejects(f.service.reconcile(r),unavailable);
});
test('no employee role email creator or member-only Foreman can grant author authority',async()=>{
  for(const mutate of [f=>Object.assign(f.docs.get('users/auth-1'),{role:'employee',accessLevel:'employee'}),
    f=>f.docs.get('projects/project-1').foremanUids=[],f=>f.docs.get('users/auth-1').accessLevel='admin',
    f=>f.docs.get('users/auth-1').operationLock='busy',f=>f.docs.get('projects/project-1').status='inactive',
    f=>f.docs.get('users/auth-1').disabled=true]){
    const f=setup();mutate(f);await assert.rejects(f.service.getBase(f.baseRequest()),unavailable);assert.equal(f.rows().length,0);
  }
  const f=setup('admin');Object.assign(f.docs.get('projects/project-1'),{memberUids:[],creatorUid:'auth-1',creatorEmail:f.auth.email});
  await assert.rejects(f.service.getBase(f.baseRequest()),unavailable);
});
test('Office MFA must be fresh current enrolled and live; ordinary Foreman MFA not invented',async()=>{
  for(const mutate of [f=>delete f.authRequest.token.firebase,f=>f.authRequest.token.firebase.second_factor_identifier='other',
    f=>f.auth.multiFactor.enrolledFactors=[],f=>f.authRequest.token.auth_time=600,f=>f.auth.disabled=true,
    f=>f.auth.tokensValidAfterTime=new Date(999000).toISOString(),f=>f.setClock(1201)]){
    const f=setup('office');mutate(f);await assert.rejects(f.service.getBase(f.baseRequest()),unavailable);
  }
  const f=setup();delete f.authRequest.token.firebase;delete f.auth.multiFactor;
  assert.equal((await f.service.getBase(f.baseRequest())).requiresFreshSignoff,true);
});
test('changed correlation payload key parent and competing child cannot overwrite or fork',async()=>{
  const f=setup(),r=await f.request();await f.service.createRevision(r);const saved=structuredClone(f.rows());
  for(const changes of [{correlationId:'correlation-other'},{idempotencyKey:'idempotency-other'},
    {changes:{items_discussed:'Different'}},{expectedParentFingerprint:'a'.repeat(64)}]){
    await assert.rejects(f.service.createRevision({...r,data:{...r.data,...changes}}),unavailable);
  }
  assert.deepEqual(f.rows(),saved);f.docs.get(f.parentPath).documentData.notes='Concurrent parent change';
  await assert.rejects(f.service.reconcile(r),unavailable);
});
test('missing partial malformed and inconsistent receipt timestamps deny without repair',async()=>{
  const empty=setup(),r=await empty.request();await assert.rejects(empty.service.reconcile(r),unavailable);assert.equal(empty.rows().length,0);
  for(const mutate of [f=>f.docs.delete(f.rows()[1][0]),f=>f.rows()[1][1].createdAt.nanoseconds++,
    f=>f.rows()[0][1].unexpected='x',f=>f.rows()[0][1].documentData.signIns[0].signature='forged',
    f=>f.rows()[1][1].result.status='complete']){
    const f=setup(),r=await f.request();await f.service.createRevision(r);mutate(f);const before=structuredClone(f.rows());
    await assert.rejects(f.service.reconcile(r),unavailable);assert.deepEqual(f.rows(),before);
  }
});
test('each create failure rolls back all new records with fixed errors',async()=>{
  for(const n of [1,2,3]){const f=setup(),r=await f.request();f.failAt(n);await assert.rejects(f.service.createRevision(r),unavailable);
    assert.equal(f.rows().length,0);assert.deepEqual(f.docs.get(f.parentPath),f.original);}
});
test('transaction retries reread assignment parent live Auth and activation',async()=>{
  for(const mutate of [f=>f.docs.get('projects/project-1').foremanUids=[],f=>f.auth.disabled=true,
    f=>f.setMode('disabled'),f=>f.docs.get(f.parentPath).documentData.notes='Changed']){
    const f=setup(),r=await f.request();f.onCommit(()=>mutate(f));await assert.rejects(f.service.createRevision(r),unavailable);
    assert.equal(f.rows().length,0);assert.equal(f.counts().commits,0);
  }
});
test('withdrawal during timestamp callback prevents staged writes committing',async()=>{
  const f=setup(),r=await f.request(),service=f.make({serverTimestamp:()=>{f.setMode('disabled');return {serverSentinel:true};}});
  await assert.rejects(service.createRevision(r),unavailable);assert.equal(f.rows().length,0);
});
test('request copied before awaits and getters denied without execution or provider text',async()=>{
  const f=setup(),r=await f.request(),promise=f.service.createRevision(r);r.data.changes.items_discussed='Mutated';
  const result=await promise;assert.equal(f.docs.get('projects/project-1/fieldForms/'+result.revisionId).documentData.items_discussed,'Revised');
  let reads=0;const changes=Object.defineProperty({},'notes',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  await assert.rejects(f.service.createRevision({...r,data:{...r.data,changes}}),unavailable);assert.equal(reads,0);
});
test('non-daily unsigned incident canonical markers and wrong stored project parents denied',async()=>{
  for(const mutate of [p=>p.formKey='incident-report',p=>p.schemaVersion='daily-safety-revision-v1',p=>p.projectId='other',
    p=>{p.documentData.supervisor_signature='';p.documentData.signIns[0].signature='';}]){
    const f=setup();mutate(f.docs.get(f.parentPath));await assert.rejects(f.service.getBase(f.baseRequest()),unavailable);
    assert.equal(f.rows().length,0);
  }
});
test('Office enrollment withdrawal during retry denies and unchanged retry creates only one trio',async()=>{
  const f=setup('office'),r=await f.request();f.onCommit(()=>f.auth.multiFactor.enrolledFactors=[]);
  await assert.rejects(f.service.createRevision(r),unavailable);assert.equal(f.rows().length,0);
  const g=setup(),q=await g.request();g.onCommit(()=>{});await g.service.createRevision(q);
  assert.equal(g.rows().length,3);assert.equal(g.counts().commits,1);
});
test('withdrawal after commit is uncertain not success and explicit confirmation adds no write',async()=>{
  const f=setup(),r=await f.request(),db=f.options.db;
  const service=f.make({db:{...db,runTransaction:async(...args)=>{
    const result=await db.runTransaction(...args);f.setMode('disabled');return result;
  }}});
  await assert.rejects(service.createRevision(r),unavailable);assert.equal(f.rows().length,3);
  f.setMode('enabled');assert.equal((await f.service.reconcile(r)).status,'awaiting-fresh-signoff');assert.equal(f.counts().commits,1);
});
test('atomic revision stores required signer slots and refuses tampered requirements on replay',async()=>{
  const f=setup(),r=await f.request(),result=await f.service.createRevision(r);
  const row=f.docs.get('projects/project-1/fieldForms/'+result.revisionId);
  assert.deepEqual(row.signoffRequirement.slots.map(s=>s.slotId),['supervisor','attendee:0']);
  assert.match(row.signoffRequirement.revisionFingerprint,/^[a-f0-9]{64}$/);
  row.signoffRequirement.slots.pop();await assert.rejects(f.service.reconcile(r),unavailable);
  assert.equal(f.counts().commits,1);assert.equal(row.state,'awaiting-fresh-signoff');
});
test('actual crew-parent authoring and signoff coverage compose without legacy signature or completion authority',async()=>{
  const f=setup(),original=f.docs.get(f.parentPath);Object.assign(original.documentData.signIns[0],{
    signedAt:'2026-10-31T12:00:00.000Z',source:'daily-access',dailyAccessSubmissionId:'a'.repeat(64)});
  const before=structuredClone(original),r=await f.request(),result=await f.service.createRevision(r);
  const row=f.docs.get('projects/project-1/fieldForms/'+result.revisionId);
  const revision={revisionId:result.revisionId,projectId:row.projectId,parentFingerprint:row.parentFingerprint,formKey:row.formKey,documentData:row.documentData};
  assert.deepEqual(assessSignoff(revision,[]).missingSlotIds,['supervisor','attendee:0']);
  const evidence=row.signoffRequirement.slots.map(s=>({slotId:s.slotId,revisionFingerprint:row.signoffRequirement.revisionFingerprint,
    actorUid:'synthetic-account',signature:'Synthetic fresh signature',confirmed:true}));
  const coverage=assessSignoff(revision,evidence);assert.equal(coverage.allRequiredEvidencePresent,true);
  assert.equal(coverage.authorizesCompletion,false);assert.equal(row.state,'awaiting-fresh-signoff');
  assert.equal(Object.hasOwn(row.documentData.signIns[0],'signedAt'),false);assert.deepEqual(f.docs.get(f.parentPath),before);
});
test('marker-stripped canonical submission or revision IDs cannot masquerade as legacy originals',async()=>{
  for(const prefix of ['s_','r_']){
    const f=setup(),id=prefix+'a'.repeat(64);f.docs.set('projects/project-1/fieldForms/'+id,structuredClone(f.original));
    await assert.rejects(f.service.getBase({auth:f.authRequest,data:{projectId:'project-1',parentId:id}}),unavailable);
    assert.equal(f.counts().commits,0);assert.deepEqual(f.docs.get('projects/project-1/fieldForms/'+id),f.original);
  }
});
