import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const catalog=require('../functions/linked-field-form-catalog.json');
const {reviewInspection}=require('../functions/linked-field-completion-policy');
const hash='0123456789abcdef0123456789abcdef';
export function historyFixture(formType='incident-report',actor='auth-1',state=null){
  const owner='auth-1',employeeId=actor==='auth-1'?'employee-1':'employee-2';
  const identityFacts={auth:{uid:actor,email:actor+'@example.invalid',emailVerified:true,disabled:false},
    profile:{uid:actor,email:actor+'@example.invalid',accountState:'active',disabled:false},
    link:{authUid:actor,authEmailCanonical:actor+'@example.invalid',employeeId,intakeId:'intake-1',state:'active',version:3,authSnapshotHash:hash,employeeSnapshotHash:hash},
    employee:{id:employeeId,snapshotHash:hash,matchCount:1,intakeMatchCount:1},
    uniqueness:{known:true,activeLinksForAuth:1,activeLinksForEmployee:1},expectedVersion:3};
  const payload=formType==='incident-report'?{incident_description:'Initial synthetic report'}:
    {date:'2026-10-25',[formType==='scissor-lift-inspection'?'operator_name':'inspector_name']:'Synthetic Inspector'};
  if(formType!=='incident-report')for(const [key,rule] of Object.entries(catalog.forms[formType]))if(rule.kind==='radio'){
    payload[key]=rule.values.find(v=>['PASS','OK','Yes','Pass'].includes(v));
  }
  const signature=formType==='scissor-lift-inspection'?'operator_signature':formType==='scaffold-checklist'?'inspector_signature':null;
  if(signature)Object.assign(payload,{[signature]:'Synthetic Signer',attestation_confirmed:'yes'});
  const complete=formType==='incident-report'?{policyVersion:'incident-needs-review-v1',state:'needs-review'}:
    {policyVersion:reviewInspection(formType,payload).policyVersion,state:'completed'};
  const record={schemaVersion:'linked-field-submission-v1',operationId:'1'.repeat(64),requestFingerprint:'2'.repeat(64),correlationId:'correlation-123',
    binding:{projectId:'project-1',authUid:owner,employeeId:'employee-1',linkVersion:3,action:'employee-field-form-create',formKey:formType},
    formType,completion:complete,payload,createdAt:{seconds:100,nanoseconds:123456789}};
  if(signature)record.attestation={policyVersion:'inspection-completion-v1',kind:'typed-name',field:signature,typedName:'Synthetic Signer',confirmed:true,actorUid:owner,timeSource:'submission.createdAt'};
  if(state==='draft'){record.completion={policyVersion:'inspection-draft-v1',state};record.payload={};delete record.attestation;}
  return {serverActorUid:actor,request:{projectId:'project-1',submissionId:'s_'+'1'.repeat(64)},identityFacts,
    project:{id:'project-1',active:true,memberUids:['auth-1','auth-2'],foremanUids:[]},record,reviewerDecision:null};
}
export function reviewer(input){return {allowed:true,actorUid:input.serverActorUid,projectId:input.request.projectId,
  submissionId:input.request.submissionId,action:'incident-read'};}
