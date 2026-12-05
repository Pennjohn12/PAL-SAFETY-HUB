'use strict';
const {createHash}=require('node:crypto');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const {createLinkedFieldFactsReader}=require('./linked-field-facts-reader');
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('./linked-field-snapshot-providers');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {decideLinkedProjectAccess}=require('./linked-project-policy');
const {verifyLinkedFieldRecordReceipts}=require('./linked-field-record-receipts');
const {normalizeFieldFormPayload}=require('./linked-field-form-payload');
const VERSION='incident-reviewer-access-v1';
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const HEX=/^[0-9a-f]{64}(?![\s\S])/;
const KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const SUB=/^s_[0-9a-f]{64}(?![\s\S])/;
const fail=()=>{throw Error('INCIDENT_REVIEWER_ACCESS_DENIED');};
function exact(v,keys){
  if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  for(const k of keys){const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();}return v;
}
function string(v,re){if(typeof v!=='string'||!re.test(v))return fail();return v;}
function integer(v,min=0){if(!Number.isSafeInteger(v)||v<min)return fail();return v;}
function canonical(v,depth=0){
  if(depth>8)return fail();
  if(v===null||typeof v==='string'||typeof v==='boolean'||(typeof v==='number'&&Number.isFinite(v)))return JSON.stringify(v);
  if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return fail();
  const keys=Reflect.ownKeys(v);if(keys.length>40||keys.some(k=>typeof k!=='string'))return fail();
  return '{'+keys.sort().map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return JSON.stringify(k)+':'+canonical(d.value,depth+1);}).join(',')+'}';
}
const hash=v=>createHash('sha256').update(canonical(v)).digest('hex');
const digest=(...parts)=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
function gid(r){return digest(VERSION,'grant',r.projectId,r.submissionId,r.reviewerUid);}
function oid(actor,key){return digest(VERSION,'operation',actor,key);}
function normalize(body,actor){
  exact(body,['action','projectId','submissionId','reviewerUid','expectedVersion','correlationId','idempotencyKey']);
  if(!['grant','revoke'].includes(body.action))return fail();
  return Object.freeze({actorUid:string(actor,UID),action:body.action,projectId:string(body.projectId,ID),submissionId:string(body.submissionId,SUB),
    reviewerUid:string(body.reviewerUid,UID),expectedVersion:integer(body.expectedVersion),correlationId:string(body.correlationId,KEY),idempotencyKey:string(body.idempotencyKey,KEY)});
}
function time(read,value){const t=exact(read(value),['seconds','nanoseconds']);integer(t.seconds);integer(t.nanoseconds);
  if(t.seconds>253402300799||t.nanoseconds>999999999)return fail();return canonical(t);}
async function get(tx,db,path){const s=await tx.get(db.doc(path));if(!s||typeof s.exists!=='boolean')return fail();
  if(!s.exists)return null;if(typeof s.data!=='function')return fail();return s.data();}
function target(v){exact(v,['employeeId','linkVersion']);string(v.employeeId,ID);integer(v.linkVersion,1);return v;}
function auditFor(request,binding,opId,fingerprint){return {schemaVersion:VERSION,operationId:opId,fingerprint,grantId:gid(request),action:request.action,
  version:request.expectedVersion+1,correlationId:request.correlationId,adminHash:digest(VERSION,'admin',request.actorUid),
  reviewerHash:digest(VERSION,'reviewer',request.reviewerUid),projectHash:digest(VERSION,'project',request.projectId),
  incidentHash:digest(VERSION,'incident',request.submissionId),targetHash:hash(binding)};}
async function operation(tx,db,id,readTimestamp){
  const op=await get(tx,db,'incidentReviewerOperations/'+id),audit=await get(tx,db,'incidentReviewerAudits/'+id);
  if(op===null&&audit===null)return null;
  exact(op,['schemaVersion','operationId','fingerprint','request','target','result','createdAt']);
  exact(op.request,['actorUid','action','projectId','submissionId','reviewerUid','expectedVersion','correlationId','idempotencyKey']);
  const {actorUid,...body}=op.request,r=normalize(body,actorUid);target(op.target);integer(r.expectedVersion+1,1);
  if(op.schemaVersion!==VERSION||op.operationId!==id||oid(r.actorUid,r.idempotencyKey)!==id||op.fingerprint!==hash(r)
    ||canonical(op.request)!==canonical(r)||r.action==='grant'&&r.actorUid===r.reviewerUid)return fail();
  const result={status:'recorded',action:r.action,version:r.expectedVersion+1,correlationId:r.correlationId};
  if(canonical(op.result)!==canonical(result))return fail();
  const expected=auditFor(r,op.target,id,op.fingerprint);exact(audit,[...Object.keys(expected),'createdAt']);
  const {createdAt,...data}=audit;
  if(canonical(data)!==canonical(expected)||time(readTimestamp,createdAt)!==time(readTimestamp,op.createdAt))return fail();
  return op;
}
async function currentGrant(tx,db,r,readTimestamp){
  const id=gid(r),g=await get(tx,db,'incidentReviewerGrants/'+id);if(g===null)return null;
  exact(g,['schemaVersion','grantId','projectId','submissionId','reviewerUid','reviewerEmployeeId','reviewerLinkVersion','state','version','changedBy','operationId','updatedAt']);
  if(g.schemaVersion!==VERSION||g.grantId!==id||g.projectId!==r.projectId||g.submissionId!==r.submissionId||g.reviewerUid!==r.reviewerUid
    ||!['active','revoked'].includes(g.state))return fail();
  string(g.changedBy,UID);string(g.operationId,HEX);string(g.reviewerEmployeeId,ID);integer(g.version,1);integer(g.reviewerLinkVersion,1);
  const op=await operation(tx,db,g.operationId,readTimestamp);if(!op)return fail();
  if(gid(op.request)!==id||g.changedBy!==op.request.actorUid||g.version!==op.result.version||g.state!==(op.request.action==='grant'?'active':'revoked')
    ||g.reviewerEmployeeId!==op.target.employeeId||g.reviewerLinkVersion!==op.target.linkVersion
    ||time(readTimestamp,g.updatedAt)!==time(readTimestamp,op.createdAt))return fail();
  return g;
}
function sessionCopy(session){
  // Only the P9 fields actually consumed, copied before any async boundary.
  const own=(o,k)=>{if(!o||typeof o!=='object'||Array.isArray(o))return fail();const d=Object.getOwnPropertyDescriptor(o,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return d.value;};
  const a=exact(own(session,'auth'),['uid','token']),t=a.token,f=own(t,'firebase');
  const token={email:own(t,'email'),email_verified:own(t,'email_verified'),auth_time:own(t,'auth_time'),iat:own(t,'iat'),
    firebase:{sign_in_second_factor:own(f,'sign_in_second_factor'),second_factor_identifier:own(f,'second_factor_identifier')}};
  if(typeof token.email!=='string'||token.email.length>254||typeof token.firebase.sign_in_second_factor!=='string'||token.firebase.sign_in_second_factor.length>80)return fail();
  integer(token.auth_time);integer(token.iat);string(token.firebase.second_factor_identifier,UID);Object.freeze(token.firebase);Object.freeze(token);
  return Object.freeze({auth:Object.freeze({uid:string(a.uid,UID),token})});
}
async function authorizeAdmin({tx,db,authApi,now,session,actorUid}){
  // New policy instance per phase/transaction attempt: never retain an allow.
  const policy=createPrivilegedAuthPolicy({authApi,nowSeconds:now,readProfile:uid=>get(tx,db,'users/'+uid)});
  const admin=await policy.requireAdminAuthority(session),fresh=await policy.requireFreshMfa(session);
  const profile=await get(tx,db,'users/'+actorUid);
  if(admin.uid!==actorUid||fresh.uid!==actorUid||fresh.role!=='admin'||fresh.ageSeconds>300
    ||profile?.accountState!=='active'||profile?.disabled!==false||(Object.hasOwn(profile,'status')&&profile.status!=='active'))return fail();
  if(Object.hasOwn(profile,'factorOperationLock')&&profile.factorOperationLock!==null)return fail();
  const clock=integer(now());if(clock-fresh.authTime>300||fresh.authTime>clock+30)return fail();
}
async function validateIncident(tx,db,r,readTimestamp){
  const incident=await get(tx,db,'projects/'+r.projectId+'/fieldForms/'+r.submissionId);
  await verifyLinkedFieldRecordReceipts({transaction:tx,db,record:incident,submissionId:r.submissionId,readTimestamp});
  if(!incident||incident.formType!=='incident-report'||incident.binding?.projectId!==r.projectId||incident.completion?.state!=='needs-review'
    ||incident.completion?.policyVersion!=='incident-needs-review-v1'||Object.hasOwn(incident,'attestation'))return fail();
  const payload=normalizeFieldFormPayload('incident-report',incident.payload);if(!payload.incident_description?.trim())return fail();
  for(const k of ['reviewed_by','reviewed_date','ehs_signature','ehs_date'])if(payload[k]?.trim())return fail();
}

// Unwired Admin-only mutation. No default SDK, endpoint, role/grant migration or
// live permissions. Reuses reviewed P9 current enrollment/session/MFA policy.
function createIncidentReviewerAccess(options){
  exact(options,['db','authApi','now','serverTimestamp','readTimestamp']);const {db,authApi,now,serverTimestamp,readTimestamp}=options;
  if(!db||typeof db.runTransaction!=='function'||typeof db.doc!=='function'||typeof db.collection!=='function'
    ||typeof authApi?.getUser!=='function'||[now,serverTimestamp,readTimestamp].some(f=>typeof f!=='function'))return fail();
  return Object.freeze({execute:async(body,session)=>{try{
    const copied=sessionCopy(session),r=normalize(body,copied.auth.uid),id=oid(r.actorUid,r.idempotencyKey),fingerprint=hash(r);
    if(r.action==='grant'&&r.actorUid===r.reviewerUid)return fail();
    return await db.runTransaction(async tx=>{
      const authorize=()=>authorizeAdmin({tx,db,authApi,now,session:copied,actorUid:r.actorUid});
      await authorize();
      const previous=await operation(tx,db,id,readTimestamp),current=await currentGrant(tx,db,r,readTimestamp);
      if(previous){if(previous.fingerprint!==fingerprint||canonical(previous.request)!==canonical(r)||!current)return fail();
        await authorize();return Object.freeze({...previous.result});}
      if((current?.version??0)!==r.expectedVersion)return fail();
      let binding;
      if(r.action==='grant'){
        if(current?.state==='active')return fail();
        await validateIncident(tx,db,r,readTimestamp);
        const facade={get:async path=>{
          if(typeof path!=='string'||!/^(?:(?:users|employeeIdentityLinks|employeeIdentityClaims|employees|newHireIntakes)\/[A-Za-z0-9:_-]{1,128}|projects\/[A-Za-z0-9_-]{1,128})(?![\s\S])/.test(path))return fail();return get(tx,db,path);
        },countMatches:async(collection,field,value,cap)=>{
          if(!['employees:emailCanonical','newHireIntakes:emailCanonical','employeeIdentityLinks:authUid','employeeIdentityLinks:employeeId'].includes(collection+':'+field)||cap!==2||typeof value!=='string'||value.length>254)return fail();
          const s=await tx.get(db.collection(collection).where(field,'==',value).limit(2));if(!Number.isInteger(s?.size)||s.size<0||s.size>2)return fail();return s.size;
        }};
        const facts=await createLinkedFieldFactsReader({tx:facade,authApi,snapshotAuth:snapshotLinkedFieldAuth,snapshotEmployee:snapshotLinkedFieldEmployee,
          normalizeProject:normalizeLinkedFieldProject})({actorUid:r.reviewerUid,projectId:r.projectId,formType:'incident-report'});
        const allowed=decideLinkedProjectAccess({...facts,request:{projectId:r.projectId,action:'project-get',formKey:null}});
        if(!allowed.allowed||allowed.binding.authUid!==r.reviewerUid)return fail();
        binding={employeeId:allowed.binding.employeeId,linkVersion:allowed.binding.linkVersion};
      }else{if(current?.state!=='active')return fail();binding={employeeId:current.reviewerEmployeeId,linkVersion:current.reviewerLinkVersion};}
      // Fresh Auth/MFA again after all reads; new factory avoids request-cache
      // reuse across phases or retries. Auth-to-commit gap is not atomic.
      await authorize();
      const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object'||Array.isArray(createdAt))return fail();
      const result={status:'recorded',action:r.action,version:r.expectedVersion+1,correlationId:r.correlationId};integer(result.version,1);
      const grant={schemaVersion:VERSION,grantId:gid(r),projectId:r.projectId,submissionId:r.submissionId,reviewerUid:r.reviewerUid,
        reviewerEmployeeId:binding.employeeId,reviewerLinkVersion:binding.linkVersion,state:r.action==='grant'?'active':'revoked',version:result.version,
        changedBy:r.actorUid,operationId:id,updatedAt:createdAt};
      if(!current)tx.create(db.doc('incidentReviewerGrants/'+gid(r)),grant);else tx.set(db.doc('incidentReviewerGrants/'+gid(r)),grant);
      tx.create(db.doc('incidentReviewerOperations/'+id),{schemaVersion:VERSION,operationId:id,fingerprint,request:r,target:binding,result,createdAt});
      tx.create(db.doc('incidentReviewerAudits/'+id),{...auditFor(r,binding,id,fingerprint),createdAt});
      return Object.freeze(result);
    },{maxAttempts:3});
  }catch{return fail();}}});
}

// Approved local-only status boundary. No incident contents, grant capability,
// search, implicit role access or browser storage. Lookup audit commits BEFORE
// the minimal response is released; failed audit/authorization means no result.
function createIncidentReviewerStatusAccess(options){
  exact(options,['db','authApi','now','serverTimestamp','readTimestamp','newAuditId']);
  const {db,authApi,now,serverTimestamp,readTimestamp,newAuditId}=options;
  if(!db||typeof db.runTransaction!=='function'||typeof db.doc!=='function'||typeof authApi?.getUser!=='function'
    ||[now,serverTimestamp,readTimestamp,newAuditId].some(f=>typeof f!=='function'))return fail();
  return Object.freeze({getStatus:async(body,session)=>{try{
    const copied=sessionCopy(session);exact(body,['projectId','submissionId','reviewerUid','correlationId']);
    const r=Object.freeze({actorUid:copied.auth.uid,projectId:string(body.projectId,ID),submissionId:string(body.submissionId,SUB),
      reviewerUid:string(body.reviewerUid,UID),correlationId:string(body.correlationId,KEY)});
    const auditId='lookup_'+string(newAuditId(),HEX),schemaVersion='incident-reviewer-status-v1';
    return await db.runTransaction(async tx=>{
      const authorize=()=>authorizeAdmin({tx,db,authApi,now,session:copied,actorUid:r.actorUid});
      await authorize();
      await validateIncident(tx,db,r,readTimestamp);
      const grant=await currentGrant(tx,db,r,readTimestamp);
      const auditRef=db.doc('incidentReviewerAudits/'+auditId);
      const prior=await tx.get(auditRef);if(!prior||prior.exists!==false)return fail();
      const result=Object.freeze({state:grant?.state??'absent',version:grant?.version??0,correlationId:r.correlationId});
      await authorize();
      const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object'||Array.isArray(createdAt))return fail();
      tx.create(auditRef,{schemaVersion,event:'incident-reviewer-assignment-status-viewed',auditId,
        adminHash:digest(schemaVersion,'admin',r.actorUid),reviewerHash:digest(schemaVersion,'reviewer',r.reviewerUid),
        projectHash:digest(schemaVersion,'project',r.projectId),incidentHash:digest(schemaVersion,'incident',r.submissionId),
        correlationHash:digest(schemaVersion,'correlation',r.correlationId),state:result.state,version:result.version,createdAt});
      return result;
    },{maxAttempts:3});
  }catch{return fail();}}});
}

// Called only by the canonical history transaction, with its fresh verified
// identity binding as third argument. No role inference or client grant fields.
function createIncidentReviewerDecisionReader(options){
  const {db,readTimestamp}=exact(options,['db','readTimestamp']);if(typeof db?.doc!=='function'||typeof readTimestamp!=='function')return fail();
  return async(selector,tx,identity)=>{
    let bound;
    try{
      exact(selector,['actorUid','projectId','submissionId','action']);string(selector.actorUid,UID);string(selector.projectId,ID);string(selector.submissionId,SUB);
      if(selector.action!=='incident-read')return fail();
      bound={actorUid:selector.actorUid,projectId:selector.projectId,submissionId:selector.submissionId,action:'incident-read'};
      exact(identity,['authUid','employeeId','linkVersion']);
      if(identity.authUid!==selector.actorUid)return fail();string(identity.employeeId,ID);integer(identity.linkVersion,1);
      const g=await currentGrant(tx,db,{projectId:selector.projectId,submissionId:selector.submissionId,reviewerUid:selector.actorUid},readTimestamp);
      return Object.freeze({allowed:Boolean(g&&g.state==='active'&&g.reviewerEmployeeId===identity.employeeId&&g.reviewerLinkVersion===identity.linkVersion),...bound});
    }catch{if(!bound)return fail();return Object.freeze({allowed:false,...bound});}
  };
}
module.exports={createIncidentReviewerAccess,createIncidentReviewerDecisionReader,createIncidentReviewerStatusAccess};
