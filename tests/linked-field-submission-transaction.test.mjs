import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionTransaction:create}=require('../functions/linked-field-submission-transaction');
const {normalizeLinkedFieldRequest}=require('../functions/linked-field-request-contract');
const {normalizeFieldFormPayload}=require('../functions/linked-field-form-payload');
const {reviewInspection}=require('../functions/linked-field-completion-policy');
const catalog=require('../functions/linked-field-form-catalog.json');
const copy=structuredClone;
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const denies=promise=>assert.rejects(promise,/^Error: LINKED_FIELD_SUBMISSION_DENIED$/);

test('read-only reconciliation confirms exact committed draft final and incident receipts without any write or timestamp creation',async()=>{
  for(const intent of ['draft','final','incident-report']){
    const f=fixture(),body=intent==='incident-report'?{...f.body,formType:'incident-report',boundedFormPayload:{incident_description:'Synthetic'}}:f.body;
    const result=await f.make(f.policy).submit(body,'auth-1',intent),before=copy(f.targetRows()),counts=f.counts();
    let timestampCalls=0;
    const reader=create({...f.options,reviewInspection:f.policy,serverTimestamp:()=>{timestampCalls++;return {serverSentinel:true};}});
    assert.deepEqual(await reader.reconcile(body,'auth-1',intent),result);
    assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,counts.commits);assert.ok(f.counts().authReads>counts.authReads);assert.equal(timestampCalls,0);
  }
});

test('missing or partially committed reconciliation receipts deny uniformly and cannot submit or recreate audit records',async()=>{
  for(const mask of [0,1,2,3,4,5,6]){
    const f=fixture(),writer=f.make(f.policy);await writer.submit(f.body,'auth-1','draft');
    const rows=f.targetRows();for(let i=0;i<3;i++)if(!(mask&(1<<i)))f.docs.delete(rows[i][0]);
    const before=copy(f.targetRows()),commits=f.counts().commits;
    let timestampCalls=0;
    const reader=create({...f.options,reviewInspection:f.policy,serverTimestamp:()=>{timestampCalls++;return {serverSentinel:true};}});
    await denies(reader.reconcile(f.body,'auth-1','draft'));assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,commits);assert.equal(timestampCalls,0);
  }
});

test('reconciliation refuses altered request intent actor or receipt metadata and never trusts a client success claim',async()=>{
  for(const alter of [
    f=>f.body.boundedFormPayload.manufacturer_name='Changed',f=>f.body.correlationId='different-correlation',
    f=>f.body.idempotencyKey='different-operation-key',f=>f.body.receipt={status:'submitted'},
    f=>{const [p,r]=f.targetRows()[0];f.docs.set(p,{...r,payload:{}});},
    f=>{const [p,r]=f.targetRows()[1];f.docs.set(p,{...r,createdAt:{seconds:101,nanoseconds:0}});}
  ]){
    const f=fixture(),writer=f.make(f.policy);await writer.submit(f.body,'auth-1','draft');alter(f);
    const before=copy(f.targetRows());await denies(writer.reconcile(f.body,'auth-1','draft'));assert.deepEqual(f.targetRows(),before);
  }
  const f=fixture(),writer=f.make(f.policy);await writer.submit(f.body,'auth-1','draft');
  await denies(writer.reconcile(f.body,'auth-1','final'));await denies(writer.reconcile(f.body,'other-actor','draft'));
  assert.equal(f.counts().commits,1);
});

test('read-only reconciliation reauthorizes every transaction retry and denies newly revoked project membership',async()=>{
  const f=fixture(),writer=f.make(f.policy);await writer.submit(f.body,'auth-1','draft');
  const before=copy(f.targetRows()),attempts=f.counts().attempts;
  f.onCommit(()=>f.docs.get('projects/project-1').memberUids=[]);
  await denies(writer.reconcile(f.body,'auth-1','draft'));
  assert.equal(f.counts().attempts,attempts+2);assert.equal(f.counts().commits,1);assert.deepEqual(f.targetRows(),before);
});

test('initial incident submission rejects source-valid reviewer/EHS signoff fields before transaction but permits empty controls',async()=>{
  for(const [field,value] of [['reviewed_by','Purported reviewer'],['reviewed_date','2026-10-24'],['ehs_signature','Purported signature'],['ehs_date','2026-10-24']]){
    const f=fixture(),body={...f.body,formType:'incident-report',boundedFormPayload:{incident_description:'Initial report',[field]:value}};
    assert.equal(normalizeLinkedFieldRequest(body,'auth-1',normalizeFieldFormPayload).allowed,true);
    await denies(f.make().submit(body,'auth-1','incident-report'));
    assert.equal(f.counts().attempts,0);assert.equal(f.targetRows().length,0);
  }
  const f=fixture(),body={...f.body,formType:'incident-report',boundedFormPayload:{incident_description:'Initial report',reviewed_by:' ',reviewed_date:'',ehs_signature:'',ehs_date:''}};
  const result=await f.make().submit(body,'auth-1','incident-report');assert.equal(result.status,'needs-review');
});

test('incident description is minimum initial content, unknown details permitted, blank input denies before reads',async()=>{
  for(const boundedFormPayload of [{},{incident_description:''},{incident_description:' \n\t'}]){
    const f=fixture();await denies(f.make().submit({...f.body,formType:'incident-report',boundedFormPayload},'auth-1','incident-report'));
    assert.equal(f.counts().attempts,0);assert.equal(f.targetRows().length,0);
  }
  const f=fixture();const body={...f.body,formType:'incident-report',boundedFormPayload:{incident_description:' Initial report '}};
  assert.equal((await f.make().submit(body,'auth-1','incident-report')).status,'needs-review');
});

test('actual completion policy preserves drafts and binds existing signature attestation to verified actor/server-createdAt',async()=>{
  const f=fixture(),adapter=f.make(reviewInspection);
  const body={...f.body,formType:'scaffold-checklist',boundedFormPayload:{},idempotencyKey:'signed-inspection-123'};
  const draft=await adapter.submit({...body,idempotencyKey:'draft-inspection-123'},'auth-1','draft');
  assert.equal(draft.status,'draft');assert.ok(f.targetRows().every(([,r])=>!Object.hasOwn(r,'attestation')));
  await denies(adapter.submit(body,'auth-1','final'));
  const payload={date:'2026-10-24',inspector_name:'Inspector',inspector_signature:'Typed Signer',attestation_confirmed:'yes'};
  for(const [key,rule] of Object.entries(catalog.forms[body.formType]))if(rule.kind==='radio')payload[key]='Yes';
  const first=Object.keys(catalog.forms[body.formType]).find(k=>catalog.forms[body.formType][k].kind==='radio');payload[first]='No';
  body.boundedFormPayload=payload;
  const result=await adapter.submit(body,'auth-1','final');assert.equal(result.status,'completed-with-defects');
  const submission=f.docs.get('projects/project-1/fieldForms/'+result.submissionId);
  assert.deepEqual(submission.attestation,{policyVersion:'inspection-completion-v1',kind:'typed-name',field:'inspector_signature',
    typedName:'Typed Signer',confirmed:true,actorUid:'auth-1',timeSource:'submission.createdAt'});
  assert.deepEqual(submission.createdAt,{seconds:100,nanoseconds:1});
  const before=copy(f.targetRows());assert.deepEqual(await adapter.submit(body,'auth-1','final'),result);assert.deepEqual(f.targetRows(),before);
  for(const [key,value] of [['actorUid','forged'],['typedName','Other'],['confirmed',false],['timeSource','client.time']]){
    submission.attestation[key]=value;await denies(adapter.submit(body,'auth-1','final'));
    submission.attestation=copy(before.find(([p])=>p.endsWith('/'+result.submissionId))[1].attestation);
  }
  const audit=f.docs.get('employeeFieldSubmissionAudits/'+result.submissionId.slice(2));
  assert.ok(!JSON.stringify(audit).includes('Typed Signer'));
  await denies(adapter.submit({...body,boundedFormPayload:{...payload,attestation_confirmed:'no'}},'auth-1','final'));
});

test('draft and incident recording cannot claim completed inspection or reviewer signoff; final needs an explicit policy',async()=>{
  const f=fixture(),adapter=f.make();
  await denies(adapter.submit(f.body,'auth-1','final'));assert.equal(f.counts().attempts,0);
  const draft=await adapter.submit(f.body,'auth-1','draft');assert.equal(draft.status,'draft');
  const incident={...f.body,formType:'incident-report',boundedFormPayload:{incident_description:'Initial report'},idempotencyKey:'incident-key-123'};
  await denies(adapter.submit(incident,'auth-1','final'));
  await denies(adapter.submit(incident,'auth-1','draft'));
  const report=await adapter.submit(incident,'auth-1','incident-report');assert.equal(report.status,'needs-review');
  assert.equal(f.targetRows().length,6);
  assert.ok(f.targetRows().every(([,r])=>!JSON.stringify(r).includes('ehs_signature')));
});

test('one atomic submission-operation-audit set and exact read-only replay bind every request dimension',async()=>{
  const f=fixture(),adapter=f.make(f.policy),result=await adapter.submit(f.body,'auth-1','final');
  assert.equal(result.status,'completed');assert.match(result.submissionId,/^s_[0-9a-f]{64}$/);
  assert.equal(f.targetRows().length,3);const before=copy(f.targetRows());
  assert.deepEqual(await adapter.submit(copy(f.body),'auth-1','final'),result);
  assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,1);
  for(const changed of [{...f.body,correlationId:'correlation-other'},
    {...f.body,boundedFormPayload:{manufacturer_name:'Changed'}},{...f.body,formType:'scaffold-checklist',boundedFormPayload:{}}]){
    await denies(adapter.submit(changed,'auth-1','final'));assert.deepEqual(f.targetRows(),before);
  }
  await denies(adapter.submit(f.body,'auth-other','final'));
  await denies(adapter.submit(f.body,'auth-1','draft'));
});

test('draft-to-final and completion-policy drift conflict under the same key; failed outcomes remain recordable',async()=>{
  const f=fixture();let defects=true,version='fixture-policy-v1';
  const adapter=f.make(()=>({policyVersion:version,complete:true,hasDefects:defects}));
  const result=await adapter.submit(f.body,'auth-1','final');assert.equal(result.status,'completed-with-defects');
  const before=copy(f.targetRows());defects=false;await denies(adapter.submit(f.body,'auth-1','final'));
  defects=true;version='fixture-policy-v2';await denies(adapter.submit(f.body,'auth-1','final'));
  assert.deepEqual(f.targetRows(),before);
  const g=fixture(),other=g.make(g.policy);await other.submit(g.body,'auth-1','draft');
  await denies(other.submit(g.body,'auth-1','final'));assert.equal(g.targetRows().length,3);
});

test('every partial/corrupt authoritative record denies replay, including nanosecond-only timestamp drift',async()=>{
  const base=fixture(),adapter=base.make(base.policy);await adapter.submit(base.body,'auth-1','final');
  const baseline=copy(base.targetRows());
  for(const [path,record] of baseline){
    for(const mutation of [r=>({...r,extra:'private'}),r=>{delete r.operationId;return r;},
      r=>({...r,requestFingerprint:'0'.repeat(64)}),r=>({...r,createdAt:{seconds:100,nanoseconds:99}}),
      r=>({...r,createdAt:null}),r=>({...r,correlationId:'correlation-wrong'})]){
      base.docs.set(path,mutation(copy(record)));await denies(adapter.submit(base.body,'auth-1','final'));base.docs.set(path,copy(record));
    }
    base.docs.delete(path);await denies(adapter.submit(base.body,'auth-1','final'));base.docs.set(path,copy(record));
  }
  const op=baseline.find(([p])=>p.startsWith('employeeFieldSubmissionOperations/'));
  base.docs.set(op[0],{...op[1],result:{...op[1].result,status:'approved'}});
  await denies(adapter.submit(base.body,'auth-1','final'));
});

test('mock commit failures at each staged create leave no partial submission, operation or audit',async()=>{
  for(const n of [1,2,3]){const f=fixture();f.failAt(n);await denies(f.make(f.policy).submit(f.body,'auth-1','final'));
    assert.equal(f.targetRows().length,0);assert.equal(f.counts().commits,0);}
});

test('mock optimistic contention creates one same-key set; changed payload with same key cannot win a second set',async()=>{
  const f=fixture(),adapter=f.make(f.policy);
  const results=await Promise.all([adapter.submit(f.body,'auth-1','final'),adapter.submit(copy(f.body),'auth-1','final')]);
  assert.deepEqual(results[0],results[1]);assert.equal(f.targetRows().length,3);assert.equal(f.counts().commits,1);
  const g=fixture(),second=g.make(g.policy);
  const outcomes=await Promise.allSettled([second.submit(g.body,'auth-1','final'),second.submit({...g.body,boundedFormPayload:{manufacturer_name:'Other'}},'auth-1','final')]);
  assert.equal(outcomes.filter(r=>r.status==='fulfilled').length,1);assert.equal(outcomes.filter(r=>r.status==='rejected').length,1);
  assert.equal(g.targetRows().length,3);
});

test('retry reauthorization and completed replay deny fresh account or UID project drift',async()=>{
  const f=fixture(),adapter=f.make(f.policy);f.onCommit(()=>{f.auth.disabled=true;});
  await denies(adapter.submit(f.body,'auth-1','final'));
  assert.equal(f.counts().attempts,2);assert.equal(f.counts().authReads,2);assert.equal(f.targetRows().length,0);
  const g=fixture(),other=g.make(g.policy);await other.submit(g.body,'auth-1','final');
  const before=copy(g.targetRows());g.docs.get('projects/project-1').memberUids=[];
  await denies(other.submit(g.body,'auth-1','final'));assert.deepEqual(g.targetRows(),before);
});

test('replay rejects still-active but changed identity version and nested submission/result/audit mutations',async()=>{
  const f=fixture(),adapter=f.make(f.policy);await adapter.submit(f.body,'auth-1','final');
  const before=copy(f.targetRows());
  for(const path of ['employeeIdentityLinks/auth-1','employeeIdentityClaims/employee-1']){
    f.docs.get(path).version=3;f.docs.get(path).lockVersion=3;
  }
  await denies(adapter.submit(f.body,'auth-1','final'));
  for(const path of ['employeeIdentityLinks/auth-1','employeeIdentityClaims/employee-1']){
    f.docs.get(path).version=2;f.docs.get(path).lockVersion=2;
  }
  for(const [path,record] of before){
    const changes=path.includes('/fieldForms/')?[r=>{r.payload.manufacturer_name='Other';},r=>{r.binding.employeeId='employee-other';},r=>{r.completion.state='approved';}]
      :path.startsWith('employeeFieldSubmissionOperations/')?[r=>{r.result.submissionId='s_'+'0'.repeat(64);},r=>{r.binding.linkVersion=3;},r=>{r.completion.extra=true;}]
      :[r=>{r.actorHash='0'.repeat(64);},r=>{r.bindingHash='0'.repeat(64);},r=>{r.event='field-approval';},r=>{r.result='approved';}];
    for(const change of changes){const altered=copy(record);change(altered);f.docs.set(path,altered);
      await denies(adapter.submit(f.body,'auth-1','final'));f.docs.set(path,copy(record));}
  }
  assert.deepEqual(f.targetRows(),before);
});

test('trusted timestamp dependency failures are fixed denials without staged partial writes or guessed timestamps',async()=>{
  for(const sentinel of [null,undefined,false,123,'server-time',[]]){
    const f=fixture();const adapter=create({...f.options,reviewInspection:f.policy,serverTimestamp:()=>sentinel});
    await denies(adapter.submit(f.body,'auth-1','final'));assert.equal(f.targetRows().length,0);
  }
  const f=fixture(),adapter=f.make(f.policy);await adapter.submit(f.body,'auth-1','final');
  for(const parts of [{seconds:100,nanoseconds:1000000000},{seconds:-1,nanoseconds:0},{seconds:100,nanoseconds:1,extra:true},null]){
    const bad=create({...f.options,reviewInspection:f.policy,readTimestamp:()=>parts});
    await denies(bad.submit(f.body,'auth-1','final'));
  }
});

test('unreviewed/malformed completion providers deny and audit excludes content, email and raw idempotency key',async()=>{
  for(const review of [undefined,()=>null,()=>({policyVersion:'x',complete:false,hasDefects:false}),
    ()=>({policyVersion:'x',complete:true,hasDefects:'false'}),()=>({policyVersion:'x',complete:true,hasDefects:false,signature:'forged'}),
    ()=>Promise.resolve({policyVersion:'x',complete:true,hasDefects:false}),()=>{throw new Error('sensitive backend token');}]){
    const f=fixture();await denies(f.make(review).submit(f.body,'auth-1','final'));assert.equal(f.targetRows().length,0);
  }
  const f=fixture();await f.make(f.policy).submit(f.body,'auth-1','final');
  const audit=f.targetRows().find(([p])=>p.startsWith('employeeFieldSubmissionAudits/'))[1];
  const text=JSON.stringify(audit);
  for(const value of ['employee@example.invalid','Synthetic','auth-1','employee-1','project-1',f.body.idempotencyKey])assert.ok(!text.includes(value));
  const source=fs.readFileSync(new URL('../functions/linked-field-submission-transaction.js',import.meta.url),'utf8');
  assert.doesNotMatch(source,/firebase-admin|console\.|fetch\(|\b(?:tx|db|ref)\.(?:add|set|update|delete)\(/);
  for(const entry of ['../functions/index.js','../functions-employee-link/index.js'])assert.doesNotMatch(fs.readFileSync(new URL(entry,import.meta.url),'utf8'),/linked-field-submission-transaction/);
});
