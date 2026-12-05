'use strict';
const {createHash}=require('node:crypto');
const VERSION='daily-safety-revision-assignment-v1',UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,
  ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const KEYS=['projectId','revisionId','slotId','expectedRevisionFingerprint','attendeeUid','expectedEmployeeId','expectedLinkVersion','identityVerified','reason','correlationId','idempotencyKey'];
const deny=()=>{throw Error('DAILY_SAFETY_ASSIGNMENT_RECORD_DENIED');};
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function str(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
function assignmentCanonical(v,depth=0,budget={nodes:0}){
  if(++budget.nodes>2048||depth>8)return deny();
  if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
  if(typeof v==='string'){if(v.length>4096)return deny();return JSON.stringify(v);}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();const keys=Reflect.ownKeys(v);
  if(keys.length>40||keys.some(k=>typeof k!=='string'))return deny();return '{'+keys.sort().map(k=>JSON.stringify(k)+':'+assignmentCanonical(own(v,k),depth+1,budget)).join(',')+'}';
}
function normalizeAssignmentRequest(body,actorUid){
  const r=exact(body,KEYS);str(actorUid,UID);str(r.projectId,ID);str(r.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/);
  str(r.slotId,/^attendee:(?:0|[1-9][0-9]{0,2})(?![\s\S])/);if(Number(r.slotId.slice(9))>149)return deny();
  str(r.expectedRevisionFingerprint,HEX);str(r.attendeeUid,UID);str(r.expectedEmployeeId,UID);str(r.correlationId,KEY);str(r.idempotencyKey,KEY);
  if(actorUid===r.attendeeUid||!Number.isSafeInteger(r.expectedLinkVersion)||r.expectedLinkVersion<1||typeof r.identityVerified!=='boolean'
    ||typeof r.reason!=='string'||!r.reason.trim()||r.reason.length>1024)return deny();
  return Object.freeze({actorUid,...r});
}
function assignmentRecords(r){
  const assignmentId=hash([VERSION,'slot',r.projectId,r.revisionId,r.slotId]),operationId=hash([VERSION,'operation',r.actorUid,r.idempotencyKey]),
    requestFingerprint=hash(r),uidClaimId=hash([VERSION,'uid',r.projectId,r.revisionId,r.attendeeUid]),employeeClaimId=hash([VERSION,'employee',r.projectId,r.revisionId,r.expectedEmployeeId]);
  const result={status:'assignment-recorded',assignmentId,revisionId:r.revisionId,slotId:r.slotId,correlationId:r.correlationId};
  const binding={schemaVersion:VERSION,assignmentId,projectId:r.projectId,revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,
    slotId:r.slotId,authUid:r.attendeeUid,employeeId:r.expectedEmployeeId,linkVersion:r.expectedLinkVersion,assignedBy:r.actorUid,operationId};
  const claim=(kind,claimId)=>({schemaVersion:VERSION,claimId,kind,assignmentId,projectId:r.projectId,revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,
    authUid:r.attendeeUid,employeeId:r.expectedEmployeeId,slotId:r.slotId,operationId});
  return {paths:{binding:'dailySafetyRevisionSignerBindings/'+assignmentId,uidClaim:'dailySafetyRevisionAssignmentClaims/'+uidClaimId,
    employeeClaim:'dailySafetyRevisionAssignmentClaims/'+employeeClaimId,operation:'dailySafetyRevisionAssignmentOperations/'+operationId,audit:'dailySafetyRevisionAssignmentAudits/'+operationId},
    rows:{binding,uidClaim:claim('uid',uidClaimId),employeeClaim:claim('employee',employeeClaimId),
      operation:{schemaVersion:VERSION,operationId,requestFingerprint,request:r,result},
      audit:{schemaVersion:VERSION,operationId,requestFingerprint,assignmentId,actorHash:hash([VERSION,r.actorUid]),subjectHash:hash([VERSION,r.attendeeUid]),
        projectHash:hash([VERSION,r.projectId]),revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,slotId:r.slotId,
        employeeHash:hash([VERSION,r.expectedEmployeeId]),linkVersion:r.expectedLinkVersion,reasonHash:hash([VERSION,r.reason]),identityVerified:true}},result};
}
function parts(value){const t=exact(value,['seconds','nanoseconds']);if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799
  ||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();return Object.freeze(t);}
// No grant from a naked binding row: reconstruct exact Admin operation/audit
// and BOTH one-to-one claims. This checks stored provenance, not current target
// eligibility or a past Admin's MFA by inference. Creation is server-only.
async function readDailySafetyAssignment({tx,db,selector,readTimestamp}){try{
  const s=exact(selector,['projectId','revisionId','slotId','revisionFingerprint','revisionCreatedAt']);
  str(s.projectId,ID);str(s.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/);str(s.slotId,/^attendee:(?:0|[1-9][0-9]{0,2})(?![\s\S])/);str(s.revisionFingerprint,HEX);
  const before=parts(s.revisionCreatedAt),bindingId=hash([VERSION,'slot',s.projectId,s.revisionId,s.slotId]);
  async function get(path){const snap=await tx.get(db.doc(path));if(!snap||typeof snap.exists!=='boolean')return deny();if(!snap.exists)return null;if(typeof snap.data!=='function')return deny();return snap.data();}
  const binding=await get('dailySafetyRevisionSignerBindings/'+bindingId);if(binding===null)return null;
  const operationId=str(own(binding,'operationId'),HEX),operation=await get('dailySafetyRevisionAssignmentOperations/'+operationId);
  if(operation===null)return deny();const stored=exact(own(operation,'request'),['actorUid',...KEYS]),{actorUid,...body}=stored;
  const r=normalizeAssignmentRequest(body,actorUid);if(!r.identityVerified||r.projectId!==s.projectId||r.revisionId!==s.revisionId||r.slotId!==s.slotId||r.expectedRevisionFingerprint!==s.revisionFingerprint)return deny();
  const expected=assignmentRecords(r);if(expected.rows.binding.assignmentId!==bindingId||expected.rows.binding.operationId!==operationId)return deny();
  const values={binding,operation};await Promise.all(['uidClaim','employeeClaim','audit'].map(async k=>{values[k]=await get(expected.paths[k]);}));let shared,bindingTime;
  for(const key of Object.keys(expected.rows)){
    const row=exact(values[key],[...Object.keys(expected.rows[key]),'createdAt']),time=parts(readTimestamp(row.createdAt)),{createdAt,...data}=row,value=assignmentCanonical(time);
    if(assignmentCanonical(data)!==assignmentCanonical(expected.rows[key])||(shared!==undefined&&shared!==value)
      ||time.seconds<before.seconds||(time.seconds===before.seconds&&time.nanoseconds<before.nanoseconds))return deny();shared=value;if(key==='binding')bindingTime=time;
  }
  return Object.freeze({...expected.rows.binding,createdAt:bindingTime});
}catch{return deny();}}
module.exports={normalizeAssignmentRequest,assignmentRecords,assignmentCanonical,readDailySafetyAssignment};
