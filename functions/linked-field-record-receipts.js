'use strict';
const {createHash}=require('node:crypto');
const VERSION='linked-field-submission-v1';
const fail=()=>{throw Error('LINKED_FIELD_RECEIPT_DENIED');};
function exact(v,keys){
  if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  for(const k of keys){const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();}return v;
}
function canonical(v,depth=0,budget={n:0}){
  if(++budget.n>8192||depth>8)return fail();
  if(v===null||typeof v==='string'||typeof v==='boolean'||(typeof v==='number'&&Number.isFinite(v)))return JSON.stringify(v);
  if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return fail();
  const keys=Reflect.ownKeys(v);if(keys.length>256||keys.some(k=>typeof k!=='string'))return fail();
  return '{'+keys.sort().map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
    return JSON.stringify(k)+':'+canonical(d.value,depth+1,budget);}).join(',')+'}';
}
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function stamp(provider,value){
  const t=exact(provider(value),['seconds','nanoseconds']);
  if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return fail();
  return {seconds:t.seconds,nanoseconds:t.nanoseconds};
}
// Receipt integrity only, NOT authorization, signer validation or a capability.
// Must be called in the same transaction as current permission/identity checks.
async function verifyLinkedFieldRecordReceipts(options){
  try{
    const {transaction,db,record,submissionId,readTimestamp}=exact(options,['transaction','db','record','submissionId','readTimestamp']);
    exact(record,['schemaVersion','operationId','requestFingerprint','correlationId','binding','formType','completion','payload','createdAt',
      ...(record&&Object.hasOwn(record,'attestation')?['attestation']:[])]);
    if(typeof submissionId!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(submissionId)||record.schemaVersion!==VERSION
      ||record.operationId!==submissionId.slice(2)||typeof record.requestFingerprint!=='string'||!/^[0-9a-f]{64}(?![\s\S])/.test(record.requestFingerprint)
      ||typeof record.correlationId!=='string'||!/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/.test(record.correlationId))return fail();
    const b=exact(record.binding,['projectId','authUid','employeeId','linkVersion','action','formKey']);
    for(const [k,re] of [['projectId',/^[A-Za-z0-9_-]{1,128}(?![\s\S])/],['authUid',/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/],['employeeId',/^[A-Za-z0-9_-]{1,128}(?![\s\S])/]])if(typeof b[k]!=='string'||!re.test(b[k]))return fail();
    if(!Number.isSafeInteger(b.linkVersion)||b.linkVersion<1||b.action!=='employee-field-form-create'||b.formKey!==record.formType)return fail();
    exact(record.completion,['policyVersion','state']);
    const binding={projectId:b.projectId,authUid:b.authUid,employeeId:b.employeeId,linkVersion:b.linkVersion,action:b.action,formKey:b.formKey};
    const common={schemaVersion:VERSION,operationId:record.operationId,requestFingerprint:record.requestFingerprint,correlationId:record.correlationId};
    const expected={employeeFieldSubmissionOperations:{...common,binding,completion:record.completion,
      result:{status:record.completion.state,submissionId,correlationId:record.correlationId}},
    employeeFieldSubmissionAudits:{...common,event:'field-submission-created',result:record.completion.state,completionPolicyVersion:record.completion.policyVersion,
      actorHash:hash([VERSION,'actor',binding.authUid]),employeeHash:hash([VERSION,'employee',binding.employeeId]),
      projectHash:hash([VERSION,'project',binding.projectId]),bindingHash:hash(binding),submissionId}};
    const time=canonical(stamp(readTimestamp,record.createdAt));
    for(const [namespace,data] of Object.entries(expected)){
      const snap=await transaction.get(db.doc(namespace+'/'+record.operationId));if(!snap||snap.exists!==true||typeof snap.data!=='function')return fail();
      const stored=exact(snap.data(),[...Object.keys(data),'createdAt']),{createdAt,...body}=stored;
      if(canonical(body)!==canonical(data)||canonical(stamp(readTimestamp,createdAt))!==time)return fail();
    }
    return true;
  }catch{return fail();}
}
module.exports={verifyLinkedFieldRecordReceipts};
