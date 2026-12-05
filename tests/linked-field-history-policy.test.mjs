import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {historyFixture,reviewer} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldHistoryPolicy:create}=require('../functions/linked-field-history-policy');
const read=create({readTimestamp:x=>({...x})});
const deny=x=>assert.deepEqual(read(x),{allowed:false,code:'LINKED_FIELD_READ_DENIED'});

test('incident reporter alone reads own linked report; project/Office/Admin labels never replace explicit reviewer decision',()=>{
  const owner=historyFixture(),result=read(owner);assert.equal(result.allowed,true);
  const peer=historyFixture('incident-report','auth-2');deny(peer);
  for(const fields of [{role:'office'},{role:'admin',admin:true},{isAdmin:true}]){
    const x=structuredClone(peer);Object.assign(x.identityFacts.profile,fields);deny(x);
  }
  peer.reviewerDecision=reviewer(peer);assert.equal(read(peer).allowed,true);
  peer.reviewerDecision.allowed=false;deny(peer);
  const replacement=historyFixture();replacement.identityFacts.link.employeeId='replacement';replacement.identityFacts.employee.id='replacement';deny(replacement);
});

test('reviewer decision binds exact actor/project/record/action and never bypasses fresh identity or UID project membership',()=>{
  for(const [key,value] of [['actorUid','other'],['projectId','other'],['submissionId','s_'+'0'.repeat(64)],['action','incident-approve'],['allowed','true']]){
    const x=historyFixture('incident-report','auth-2');x.reviewerDecision={...reviewer(x),[key]:value};deny(x);
  }
  for(const mutate of [x=>x.reviewerDecision.extra=true,x=>delete x.reviewerDecision.action,
    x=>x.identityFacts.auth.disabled=true,x=>x.identityFacts.auth.emailVerified=false,
    x=>x.identityFacts.profile.disabled=true,x=>x.identityFacts.link.state='revoked',
    x=>x.identityFacts.uniqueness.known=false,x=>x.project.memberUids=[],x=>x.project.active=false,
    x=>x.project.memberEmails=['auth-2@example.invalid'],x=>x.serverActorUid='other']){
    const x=historyFixture('incident-report','auth-2');x.reviewerDecision=reviewer(x);mutate(x);deny(x);
  }
});

test('exact versioned server record schema, completion, signature binding and full timestamp precision reject corruption',()=>{
  const mutations=[x=>x.record.schemaVersion='legacy',x=>x.record.operationId='0'.repeat(64),
    x=>x.record.requestFingerprint='bad',x=>x.record.correlationId='short',x=>x.record.extra=true,
    x=>x.record.binding.projectId='other',x=>x.record.binding.action='project-get',x=>x.record.binding.formKey='incident-report',
    x=>x.record.binding.linkVersion=0,x=>x.record.completion.state='approved',x=>x.record.completion.policyVersion='unknown',
    x=>x.record.payload.actorUid='forged',x=>delete x.record.payload.date,x=>delete x.record.attestation,
    x=>x.record.attestation.actorUid='other',x=>x.record.attestation.confirmed=false,x=>x.record.attestation.extra=true,
    x=>x.record.createdAt.nanoseconds=1e9,x=>x.record.createdAt.seconds=-1,x=>x.record.createdAt.extra=true];
  for(const mutate of mutations){const x=historyFixture('scaffold-checklist');mutate(x);deny(x);}
  const fine=read(historyFixture('scaffold-checklist'));assert.equal(fine.view.createdAt.nanoseconds,123456789);
  for(const change of [x=>x.record.payload.incident_description=' ',x=>x.record.payload.reviewed_by='Forged reviewer',
    x=>x.record.completion.state='completed',x=>x.record.attestation={}]){
    const x=historyFixture();change(x);deny(x);
  }
});

test('drafts remain private; completed ordinary inspections preserve exact UID project-reader access without incident leakage',()=>{
  assert.equal(read(historyFixture('harness-checklist','auth-1','draft')).allowed,true);
  const draft=historyFixture('harness-checklist','auth-2','draft');draft.reviewerDecision=reviewer(draft);deny(draft);
  for(const form of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
    'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']){
    const x=historyFixture(form,'auth-2');assert.equal(read(x).allowed,true,form);
    x.project.memberUids=[];deny(x);
  }
});

test('authorized view is bounded/frozen and omits internal authority, operation/audit and identity fields',()=>{
  const x=historyFixture(),before=structuredClone(x),result=read(x);
  assert.deepEqual(x,before);assert.ok(Object.isFrozen(result));assert.ok(Object.isFrozen(result.view));
  assert.ok(Object.isFrozen(result.view.documentData));assert.ok(Object.isFrozen(result.view.createdAt));
  assert.deepEqual(Object.keys(result.view).sort(),['createdAt','documentData','formKey','id','status']);
  const text=JSON.stringify(result.view);
  for(const key of ['binding','operationId','requestFingerprint','correlationId','reviewerDecision','identityFacts','actorUid','employeeId'])assert.ok(!text.includes('"'+key+'"'));
  assert.equal(result.view.status,'needs-review');
});

test('getters/symbols/prototypes, injected selectors and dependency failures deny with no private diagnostics',()=>{
  let calls=0;
  for(const scope of ['record','project','identityFacts','request']){
    const x=historyFixture();Object.defineProperty(x[scope],'private',{enumerable:true,get(){calls++;throw Error('private email/token');}});deny(x);
  }
  assert.equal(calls,0);
  for(const mutate of [x=>x.request.email='injected',x=>x.request.submissionId='legacy-id',
    x=>x.record[Symbol('hidden')]=true,x=>Object.setPrototypeOf(x.record,{})]){const x=historyFixture();mutate(x);deny(x);}
  const bad=create({readTimestamp:()=>{throw Error('private path/token');}});assert.deepEqual(bad(historyFixture()),{allowed:false,code:'LINKED_FIELD_READ_DENIED'});
  assert.throws(()=>create({readTimestamp:x=>x,extra:true}),/^Error: LINKED_FIELD_READ_DENIED$/);
  assert.throws(()=>create({readTimestamp:undefined}),/^Error: LINKED_FIELD_READ_DENIED$/);
  for(const file of ['../functions/index.js','../functions-employee-link/index.js'])assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/linked-field-history-policy/);
});
