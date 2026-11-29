'use strict';

// Pure, unwired contract. All evidence must come from trusted server operations.
const crypto=require('crypto');
const VERSION='P9_NEW_STAFF_PROVENANCE_V1';
const MAX_RESERVATION_SECONDS=86400; // Conservative local default, not live UX configuration.
const ROLES=new Set(['admin','office']);
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const HEX=/^[a-f0-9]{64}$/;
const KEY=/^[A-Za-z0-9_-]{12,120}$/;
function deny(){const e=new Error('New staff provenance denied.');e.code='permission-denied';throw e;}
function exact(v,keys){if(!v||typeof v!=='object'||Array.isArray(v)
  ||Object.keys(v).sort().join('|')!==[...keys].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!UID.test(v))deny();return v;}
function hex(v){if(typeof v!=='string'||!HEX.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function email(v){if(typeof v!=='string'||v.length<3||v.length>254||v!==v.trim()
  ||v!==v.toLowerCase()||/\s/.test(v))deny();
  const parts=v.split('@');
  if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return v;}
function hash(parts){return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');}
function opId(actorUid,key){return hash([VERSION,'operation',uid(actorUid),key]);}
function staffUid(){return `staff_${crypto.randomBytes(24).toString('hex')}`;}
function intent(actorUid,targetEmail,intendedRole,key){return hash([VERSION,'intent',actorUid,targetEmail,intendedRole,key]);}
function admin(actor,current,now){
  exact(actor,['uid','email','role','factorType','factorUid','authTime','ageSeconds']);
  exact(current,['uid','role','accessLevel','accountState','profileDisabled','authDisabled','emailVerified']);
  uid(actor.uid);email(actor.email);uid(actor.factorUid);epoch(actor.authTime);uid(current.uid);
  if(actor.role!=='admin'||actor.factorType!=='phone'||current.uid!==actor.uid
    ||current.role!=='admin'||current.accessLevel!=='admin'||current.accountState!=='active'
    ||current.profileDisabled!==false||current.authDisabled!==false||current.emailVerified!==true
    ||!Number.isSafeInteger(actor.ageSeconds)||actor.ageSeconds<0||actor.ageSeconds>300
    ||actor.authTime>now+30||Math.max(0,now-actor.authTime)!==actor.ageSeconds)deny();
}
function auth(v){
  exact(v,['uid','email','createdAt','disabled','emailVerified','enrolledFactors']);
  uid(v.uid);email(v.email);epoch(v.createdAt);
  if(v.disabled!==false||typeof v.emailVerified!=='boolean'||!Array.isArray(v.enrolledFactors))deny();
  return v;
}
function employee(v,value){
  exact(v,['uid','email','role','accessLevel','accountState','profileDisabled',
    'authUid','authEmail','authCreatedAt','authDisabled','emailVerified','enrolledFactors']);
  uid(v.uid);uid(v.authUid);email(v.email);email(v.authEmail);epoch(v.authCreatedAt);
  if(v.uid!==value.targetUid||v.authUid!==v.uid||v.email!==value.targetEmail
    ||v.authEmail!==v.email||v.authCreatedAt!==value.authCreatedAt
    ||v.role!=='employee'||v.accessLevel!=='employee'||v.accountState!=='active'
    ||v.profileDisabled!==false||v.authDisabled!==false||v.emailVerified!==true
    ||!Array.isArray(v.enrolledFactors)||v.enrolledFactors.length!==0)deny();
}
function receipt(v,value){
  exact(v,['source','operationId','uid','email','authCreatedAt']);
  if(v.source!=='acknowledged-createUser-result'||v.operationId!==value.operationId
    ||v.uid!==value.targetUid||v.email!==value.targetEmail)deny();
  epoch(v.authCreatedAt);
  return hash([VERSION,'receipt',v.source,v.operationId,v.uid,v.email,v.authCreatedAt]);
}
function record(v){
  exact(v,['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
    'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
    'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason']);
  uid(v.issuerUid);uid(v.targetUid);email(v.targetEmail);epoch(v.reservedAt);
  hex(v.operationId);hex(v.intentFingerprint);
  if(v.schemaVersion!==VERSION||!ROLES.has(v.intendedRole)
    ||typeof v.idempotencyKey!=='string'||!KEY.test(v.idempotencyKey)
    ||v.operationId!==opId(v.issuerUid,v.idempotencyKey)
    ||!/^staff_[a-f0-9]{48}$/.test(v.targetUid)
    ||v.intentFingerprint!==intent(v.issuerUid,v.targetEmail,v.intendedRole,v.idempotencyKey))deny();
  const created=v.authCreatedAt!==null;
  if(created){epoch(v.authCreatedAt);hex(v.receiptHash);
    if(v.authCreatedAt<(v.reservedAt-30)*1000
      ||v.authCreatedAt>(v.reservedAt+300)*1000)deny();}
  else if(v.receiptHash!==null)deny();
  if(v.invitationId!==null)hex(v.invitationId);
  if(v.claimFingerprint!==null)hex(v.claimFingerprint);
  const shape=v.status==='auth-create-reserved'&&v.version===1&&!created
      &&v.invitationId===null&&v.claimFingerprint===null&&v.consumedReason===null
    ||v.status==='auth-create-fenced'&&v.version===2&&!created
      &&v.invitationId===null&&v.claimFingerprint===null&&v.consumedReason===null
    ||v.status==='disabled-origin-confirmed'&&v.version===3&&created
      &&v.invitationId===null&&v.claimFingerprint===null&&v.consumedReason===null
    ||v.status==='available'&&v.version===2&&created
      &&v.invitationId===null&&v.claimFingerprint===null&&v.consumedReason===null
    ||v.status==='invitation-reserved'&&v.version===3&&created
      &&v.invitationId!==null&&v.claimFingerprint===null&&v.consumedReason===null
    ||v.status==='consumed'&&v.version===4&&created&&v.invitationId!==null
      &&(v.consumedReason==='claim'&&v.claimFingerprint!==null
        ||v.consumedReason==='revoke'&&v.claimFingerprint===null);
  if(!shape)deny();return v;
}
function observation(v){return Object.freeze({decision:'OBSERVE_ONLY',operationId:v.operationId,
  expectedVersion:v.version,nextRecord:null,event:null});}
function transition(v,name,actorUid,now,changes){
  const next=Object.freeze({...v,...changes,version:v.version+1});record(next);
  return Object.freeze({decision:name,operationId:v.operationId,expectedVersion:v.version,
    nextRecord:next,event:Object.freeze({schemaVersion:VERSION,
      eventId:`${v.operationId}_${next.version}`,operationId:v.operationId,
      actorUid,transition:name,occurredAt:now,version:next.version})});
}
function reserveCreation({issuer,issuerCurrent,targetEmail,intendedRole,idempotencyKey,existing=null,now}={}){
  epoch(now);admin(issuer,issuerCurrent,now);email(targetEmail);
  if(!ROLES.has(intendedRole)||typeof idempotencyKey!=='string'||!KEY.test(idempotencyKey))deny();
  const operationId=opId(issuer.uid,idempotencyKey);
  const intentFingerprint=intent(issuer.uid,targetEmail,intendedRole,idempotencyKey);
  if(existing!==null){record(existing);
    if(existing.operationId!==operationId||existing.intentFingerprint!==intentFingerprint)deny();
    return observation(existing);}
  const created=Object.freeze({schemaVersion:VERSION,operationId,intentFingerprint,
    issuerUid:issuer.uid,targetUid:staffUid(),targetEmail,intendedRole,idempotencyKey,
    reservedAt:now,version:1,status:'auth-create-reserved',authCreatedAt:null,
    receiptHash:null,invitationId:null,claimFingerprint:null,consumedReason:null});
  record(created);
  return Object.freeze({decision:'CREATE_RESERVATION',operationId,expectedVersion:0,
    nextRecord:created,event:Object.freeze({schemaVersion:VERSION,
      eventId:`${operationId}_1`,operationId,actorUid:issuer.uid,
      transition:'CREATE_RESERVATION',occurredAt:now,version:1})});
}
function confirmCreation({reservation,createReceipt,currentAuth,now}={}){
  epoch(now);const v=record(reservation);const receiptHash=receipt(createReceipt,v);
  auth(currentAuth);
  if(currentAuth.uid!==v.targetUid||currentAuth.email!==v.targetEmail
    ||currentAuth.createdAt!==createReceipt.authCreatedAt)deny();
  if(v.status!=='auth-create-reserved'){
    if(v.receiptHash!==receiptHash||v.authCreatedAt!==createReceipt.authCreatedAt)deny();
    return observation(v);
  }
  if(currentAuth.enrolledFactors.length!==0||now<v.reservedAt
    ||now>v.reservedAt+300||createReceipt.authCreatedAt>(now+30)*1000)deny();
  return transition(v,'CONFIRM_CREATION',v.issuerUid,now,{status:'available',
    authCreatedAt:createReceipt.authCreatedAt,receiptHash});
}
// Pure disabled-first path. Persistence must CAS the fence before the one external
// createUser attempt; observing an existing fence never authorizes another call.
function fenceCreation({reservation,issuer,issuerCurrent,now}={}){
  epoch(now);const v=record(reservation);admin(issuer,issuerCurrent,now);
  if(issuer.uid!==v.issuerUid||now<v.reservedAt||now>v.reservedAt+300)deny();
  if(v.status==='auth-create-fenced'||v.status==='disabled-origin-confirmed')
    return observation(v);
  if(v.status!=='auth-create-reserved')deny();
  return transition(v,'FENCE_CREATION',issuer.uid,now,{status:'auth-create-fenced'});
}
function confirmDisabledCreation({fenced,createReceipt,currentAuth,now}={}){
  epoch(now);const v=record(fenced);const receiptHash=receipt(createReceipt,v);
  exact(currentAuth,['uid','email','createdAt','disabled','emailVerified','enrolledFactors']);
  uid(currentAuth.uid);email(currentAuth.email);epoch(currentAuth.createdAt);
  if(currentAuth.uid!==v.targetUid||currentAuth.email!==v.targetEmail
    ||currentAuth.createdAt!==createReceipt.authCreatedAt
    ||currentAuth.disabled!==true||currentAuth.emailVerified!==false
    ||!Array.isArray(currentAuth.enrolledFactors)||currentAuth.enrolledFactors.length!==0)deny();
  if(v.status==='disabled-origin-confirmed'){
    if(v.receiptHash!==receiptHash||v.authCreatedAt!==createReceipt.authCreatedAt)deny();
    return observation(v);
  }
  if(v.status!=='auth-create-fenced'||now<v.reservedAt||now>v.reservedAt+300
    ||createReceipt.authCreatedAt>(now+30)*1000)deny();
  return transition(v,'CONFIRM_DISABLED_ORIGIN',v.issuerUid,now,
    {status:'disabled-origin-confirmed',authCreatedAt:createReceipt.authCreatedAt,receiptHash});
}
function reserveInvitation({provenance,issuer,issuerCurrent,invitationId,currentEmployee,now}={}){
  epoch(now);const v=record(provenance);hex(invitationId);
  admin(issuer,issuerCurrent,now);
  if(issuer.uid!==v.issuerUid)deny();
  if(v.status==='invitation-reserved'||v.status==='consumed'){
    if(v.invitationId!==invitationId)deny();return observation(v);}
  if(v.status!=='available'||now*1000<v.authCreatedAt
    ||now*1000>v.authCreatedAt+MAX_RESERVATION_SECONDS*1000)deny();
  employee(currentEmployee,v);
  return transition(v,'RESERVE_INVITATION',v.issuerUid,now,
    {status:'invitation-reserved',invitationId});
}
function consumeForClaim({provenance,invitationId,verifiedSession,currentEmployee,now}={}){
  epoch(now);const v=record(provenance);hex(invitationId);
  exact(verifiedSession,['uid','email','emailVerified','authTime','issuedAt',
    'revoked','secondFactor','sessionFingerprint']);
  uid(verifiedSession.uid);email(verifiedSession.email);hex(verifiedSession.sessionFingerprint);
  epoch(verifiedSession.authTime);epoch(verifiedSession.issuedAt);
  if(verifiedSession.uid!==v.targetUid||verifiedSession.email!==v.targetEmail
    ||verifiedSession.emailVerified!==true||verifiedSession.revoked!==false
    ||verifiedSession.secondFactor!==false||verifiedSession.issuedAt<verifiedSession.authTime
    ||verifiedSession.authTime>now+30||verifiedSession.issuedAt>now+30
    ||now-verifiedSession.authTime>300)deny();
  const claimFingerprint=verifiedSession.sessionFingerprint;
  if(v.invitationId!==invitationId)deny();
  if(v.status==='consumed'){
    if(v.consumedReason!=='claim'||v.claimFingerprint!==claimFingerprint)deny();
    return observation(v);}
  if(v.status!=='invitation-reserved'||now*1000<v.authCreatedAt
    ||now*1000>v.authCreatedAt+MAX_RESERVATION_SECONDS*1000)deny();
  employee(currentEmployee,v);
  return transition(v,'CONSUME_CLAIM',v.targetUid,now,
    {status:'consumed',claimFingerprint,consumedReason:'claim'});
}
function closeForRevocation({provenance,invitationId,issuer,issuerCurrent,now}={}){
  epoch(now);const v=record(provenance);hex(invitationId);
  admin(issuer,issuerCurrent,now);
  if(v.invitationId!==invitationId)deny();
  if(v.status==='consumed'){
    // A claimed invitation may still be revoked. Its marker stays consumed.
    return observation(v);}
  if(v.status!=='invitation-reserved'||now*1000<v.authCreatedAt)deny();
  return transition(v,'CONSUME_REVOKE',issuer.uid,now,
    {status:'consumed',consumedReason:'revoke'});
}
function requireConsumedClaimBinding({provenance,invitation}={}){
  const v=record(provenance);
  if(!invitation||typeof invitation!=='object'||Array.isArray(invitation)
    ||v.status!=='consumed'||v.consumedReason!=='claim'
    ||v.operationId!==invitation.provenanceId
    ||v.invitationId!==invitation.invitationId
    ||v.issuerUid!==invitation.issuerUid
    ||v.targetUid!==invitation.targetUid||v.targetEmail!==invitation.targetEmail
    ||v.authCreatedAt!==invitation.targetAuthCreatedAt
    ||v.intendedRole!==invitation.intendedRole
    ||v.claimFingerprint!==invitation.claim?.sessionFingerprint)deny();
  return true;
}
module.exports={VERSION,MAX_RESERVATION_SECONDS,reserveCreation,fenceCreation,
  confirmCreation,confirmDisabledCreation,
  reserveInvitation,consumeForClaim,closeForRevocation,requireConsumedClaimBinding,
  validateProvenanceRecord:record,computeCreateReceiptHash:receipt};
