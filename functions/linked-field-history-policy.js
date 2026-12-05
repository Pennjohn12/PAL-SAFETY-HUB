'use strict';

const {decideLinkedProjectAccess}=require('./linked-project-policy');
const {normalizeFieldFormPayload}=require('./linked-field-form-payload');
const {reviewInspection}=require('./linked-field-completion-policy');
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const HEX=/^[0-9a-f]{64}(?![\s\S])/;
const KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const denied=()=>{throw Error('LINKED_FIELD_READ_DENIED');};
function exact(value,keys){
  if(!value||typeof value!=='object'||Array.isArray(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return denied();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return denied();}
  return value;
}
function scalar(value,pattern){if(typeof value!=='string'||!pattern.test(value))return denied();return value;}
function ownData(value,depth=0,budget={nodes:0}){
  if(++budget.nodes>8192||depth>8)return denied();
  if(value===null||typeof value==='boolean'||typeof value==='string'||(typeof value==='number'&&Number.isFinite(value)))return;
  if(!value||typeof value!=='object')return denied();
  const keys=Reflect.ownKeys(value);
  if(Array.isArray(value)){
    if(Object.getPrototypeOf(value)!==Array.prototype||value.length>500||keys.length!==value.length+1)return denied();
    for(let i=0;i<value.length;i++){const d=Object.getOwnPropertyDescriptor(value,String(i));
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return denied();ownData(d.value,depth+1,budget);}return;
  }
  if(![Object.prototype,null].includes(Object.getPrototypeOf(value))||keys.length>256)return denied();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);
    if(typeof key!=='string'||!d?.enumerable||!Object.hasOwn(d,'value'))return denied();ownData(d.value,depth+1,budget);}
}

// UNWIRED single-record authorization/projection, NOT a database reader or list
// capability. The server must assemble fresh canonical identity/project facts,
// exact-read the server-owned record, and supply the reviewed timestamp provider.
// reviewerDecision is a fresh trusted-provider result, NEVER a browser field,
// role inference or database grant schema. No provider exists here: default deny.
// No assignment/review/write endpoint, MFA bypass or new role is introduced.
function createLinkedFieldHistoryPolicy(options){
  const {readTimestamp}=exact(options,['readTimestamp']);
  if(typeof readTimestamp!=='function')return denied();
  return input=>{
    try{
      exact(input,['serverActorUid','request','identityFacts','project','record','reviewerDecision']);
      exact(input.request,['projectId','submissionId']);
      scalar(input.serverActorUid,UID);scalar(input.request.projectId,ID);
      if(typeof input.request.submissionId!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(input.request.submissionId))return denied();
      ownData(input.identityFacts);ownData(input.project);
      const permission=decideLinkedProjectAccess({request:{projectId:input.request.projectId,action:'project-get',formKey:null},
        identityFacts:input.identityFacts,project:input.project});
      if(permission.allowed!==true||permission.binding.authUid!==input.serverActorUid)return denied();
      const record=input.record;
      // Discover optional key without invoking any accessor; then exact-check all.
      const signed=record&&Object.hasOwn(record,'attestation');
      exact(record,['schemaVersion','operationId','requestFingerprint','correlationId','binding','formType','completion','payload','createdAt',...(signed?['attestation']:[])]);
      if(record.schemaVersion!=='linked-field-submission-v1'||record.operationId!==input.request.submissionId.slice(2))return denied();
      scalar(record.operationId,HEX);scalar(record.requestFingerprint,HEX);scalar(record.correlationId,KEY);
      const binding=exact(record.binding,['projectId','authUid','employeeId','linkVersion','action','formKey']);
      scalar(binding.authUid,UID);scalar(binding.employeeId,ID);
      if(binding.projectId!==input.request.projectId||binding.action!=='employee-field-form-create'
        ||binding.formKey!==record.formType||!Number.isSafeInteger(binding.linkVersion)||binding.linkVersion<1)return denied();
      const completion=exact(record.completion,['policyVersion','state']);
      const isOwner=binding.authUid===input.serverActorUid&&binding.employeeId===permission.binding.employeeId;
      let isReviewer=false;
      if(input.reviewerDecision!==null){
        const grant=exact(input.reviewerDecision,['allowed','actorUid','projectId','submissionId','action']);
        if(typeof grant.allowed!=='boolean'||grant.actorUid!==input.serverActorUid||grant.projectId!==input.request.projectId
          ||grant.submissionId!==input.request.submissionId||grant.action!=='incident-read')return denied();
        isReviewer=grant.allowed;
      }
      // No current role/Office/project membership alone grants incident content.
      // Local drafts remain private to their linked author, not project history.
      if(record.formType==='incident-report'&&!isOwner&&!isReviewer)return denied();
      if(completion.state==='draft'&&!isOwner)return denied();
      const payload=normalizeFieldFormPayload(record.formType,record.payload);
      if(record.formType==='incident-report'){
        if(completion.state!=='needs-review'||completion.policyVersion!=='incident-needs-review-v1'
          ||!payload.incident_description?.trim()||signed)return denied();
        for(const key of ['reviewed_by','reviewed_date','ehs_signature','ehs_date'])if(payload[key]?.trim())return denied();
      }else if(completion.state==='draft'){
        if(completion.policyVersion!=='inspection-draft-v1'||signed)return denied();
      }else{
        const policy=reviewInspection(record.formType,payload);
        if(completion.policyVersion!==policy.policyVersion||completion.state!==(policy.hasDefects?'completed-with-defects':'completed'))return denied();
        const signature=record.formType==='scaffold-checklist'?'inspector_signature':record.formType==='scissor-lift-inspection'?'operator_signature':null;
        if(Boolean(signature)!==Boolean(signed))return denied();
        if(signature){const a=exact(record.attestation,['policyVersion','kind','field','typedName','confirmed','actorUid','timeSource']);
          if(a.policyVersion!==policy.policyVersion||a.kind!=='typed-name'||a.field!==signature||a.typedName!==payload[signature]
            ||a.confirmed!==true||a.actorUid!==binding.authUid||a.timeSource!=='submission.createdAt')return denied();}
      }
      const stamp=exact(readTimestamp(record.createdAt),['seconds','nanoseconds']);
      if(!Number.isSafeInteger(stamp.seconds)||stamp.seconds<0||stamp.seconds>253402300799
        ||!Number.isInteger(stamp.nanoseconds)||stamp.nanoseconds<0||stamp.nanoseconds>999999999)return denied();
      // UI-compatible content shape only: no operation/audit IDs, hashes,
      // identity-link evidence, raw Auth, reviewer grant or authority capability.
      return Object.freeze({allowed:true,code:'LINKED_FIELD_READ_ALLOWED',view:Object.freeze({
        id:input.request.submissionId,formKey:record.formType,documentData:payload,status:completion.state,
        createdAt:Object.freeze({seconds:stamp.seconds,nanoseconds:stamp.nanoseconds})})});
    }catch{return Object.freeze({allowed:false,code:'LINKED_FIELD_READ_DENIED'});}
  };
}
module.exports={createLinkedFieldHistoryPolicy};
