'use strict';
const crypto=require('crypto');
const provenance=require('./new-staff-provenance-policy');
const VERSION='P9_EMAIL_SETUP_ACTIVATION_V1',HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const PROFILE_KEYS=['schemaVersion','uid','email','role','accessLevel','accountState','disabled',
  'registrationProvenance','staffSetupOperationId','authCreatedAt','createdAt'];
const SETUP_KEYS=['schemaVersion','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','invitationHash','issuerUid','createdAt','expiresAt','version','status',
  'activationAttemptId','activationStartedAt','enableOutcome'];
function deny(){const error=Error('New staff email setup activation denied.');
  error.code='permission-denied';throw error;}
function exact(v,keys){if(!v||typeof v!=='object'||Array.isArray(v)
  ||Object.keys(v).sort().join('|')!==[...keys].sort().join('|'))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function hex(v){if(typeof v!=='string'||!HEX.test(v))deny();return v;}
function uid(v){if(typeof v!=='string'||!UID.test(v))deny();return v;}
function email(v){if(typeof v!=='string'||v.length<3||v.length>254||v!==v.trim()
  ||v!==v.toLowerCase()||/\s/.test(v))deny();const parts=v.split('@');
  if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return v;}
function secret(v){if(typeof v!=='string'||v.length<43||v.length>128
  ||!/^[A-Za-z0-9_-]+$/.test(v))deny();return v;}
function hash(parts){return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');}
function invitationHashFor(operationId,invitationSecret){hex(operationId);secret(invitationSecret);
  return hash([VERSION,'invitation',operationId,invitationSecret]);}
function snapshotIssuer(v){exact(v,['uid','email','role','factorType','factorUid','authTime']);
  uid(v.uid);email(v.email);uid(v.factorUid);epoch(v.authTime);
  if(v.role!=='admin'||v.factorType!=='phone')deny();return Object.freeze({...v});}
function snapshotCreateReceipt(v){exact(v,['source','operationId','uid','email','authCreatedAt']);
  hex(v.operationId);uid(v.uid);email(v.email);epoch(v.authCreatedAt);
  if(v.source!=='acknowledged-createUser-result')deny();return Object.freeze({...v});}
function snapshotIssuerAuth(v){exact(v,['uid','email','disabled','emailVerified']);
  uid(v.uid);email(v.email);
  if(typeof v.disabled!=='boolean'||typeof v.emailVerified!=='boolean')deny();
  return Object.freeze({...v});}
function snapshotTargetAuth(v){
  exact(v,['uid','email','createdAt','disabled','emailVerified','enrolledFactors']);
  uid(v.uid);email(v.email);epoch(v.createdAt);
  if(typeof v.disabled!=='boolean'||typeof v.emailVerified!=='boolean'
    ||!Array.isArray(v.enrolledFactors))deny();
  return Object.freeze({...v,enrolledFactors:Object.freeze([...v.enrolledFactors])});}
function snapshotDisabledOrigin({origin,operationId,issuerUid,createReceipt}={}){
  hex(operationId);uid(issuerUid);const receipt=snapshotCreateReceipt(createReceipt);
  if(receipt.operationId!==operationId)deny();
  const observed=provenance.confirmDisabledCreation({fenced:origin,createReceipt:receipt,
    currentAuth:{uid:receipt.uid,email:receipt.email,createdAt:receipt.authCreatedAt,
      disabled:true,emailVerified:false,enrolledFactors:[]},
    now:Math.floor(receipt.authCreatedAt/1000)});
  if(observed.decision!=='OBSERVE_ONLY'||origin.operationId!==operationId
    ||origin.issuerUid!==issuerUid||origin.status!=='disabled-origin-confirmed'
    ||origin.version!==3)deny();
  return Object.freeze({...origin});
}
function validateAuthority(issuer,current,now){
  snapshotIssuer(issuer);
  exact(current,['uid','role','accessLevel','accountState','profileDisabled','authDisabled',
    'emailVerified']);epoch(issuer.authTime);
  uid(issuer.uid);uid(issuer.factorUid);
  if(email(issuer.email)!==issuer.email
    ||issuer.factorType!=='phone'||current.uid!==issuer.uid||issuer.role!=='admin'
    ||current.role!=='admin'||current.accessLevel!=='admin'||current.accountState!=='active'
    ||current.profileDisabled!==false||current.authDisabled!==false
    ||current.emailVerified!==true||now-issuer.authTime>300||issuer.authTime>now+30)deny();
}
function validateOrigin({origin,createReceipt,currentAuth,audit3,profile}){
  const observed=provenance.confirmDisabledCreation({fenced:origin,createReceipt,currentAuth,
    now:Math.floor(currentAuth.createdAt/1000)});
  if(observed.decision!=='OBSERVE_ONLY'||observed.operationId!==origin.operationId
    ||origin.status!=='disabled-origin-confirmed'||origin.version!==3)deny();
  exact(audit3,['schemaVersion','eventId','operationId','actorUid','transition','occurredAt','version']);
  if(audit3.schemaVersion!==provenance.VERSION||audit3.eventId!==`${origin.operationId}_3`
    ||audit3.operationId!==origin.operationId||audit3.actorUid!==origin.issuerUid
    ||audit3.transition!=='CONFIRM_DISABLED_ORIGIN'||audit3.version!==3
    ||!Number.isSafeInteger(audit3.occurredAt)||audit3.occurredAt<origin.reservedAt
    ||audit3.occurredAt>origin.reservedAt+300)deny();
  exact(profile,PROFILE_KEYS);
  if(profile.schemaVersion!=='P9_DISABLED_ORIGIN_PROFILE_V1'||profile.uid!==origin.targetUid
    ||profile.email!==origin.targetEmail||profile.role!=='employee'
    ||profile.accessLevel!=='employee'||profile.accountState!=='new-staff-setup-pending'
    ||profile.disabled!==true||profile.registrationProvenance!=='admin-controlled-disabled-v1'
    ||profile.staffSetupOperationId!==origin.operationId
    ||profile.authCreatedAt!==origin.authCreatedAt||profile.createdAt!==audit3.occurredAt)deny();
}
function validateCanonicalSetup(v,{origin=null,audit3=null}={}){
  exact(v,SETUP_KEYS);hex(v.setupId);hex(v.operationId);
  hex(v.invitationHash);epoch(v.targetAuthCreatedAt);epoch(v.createdAt);epoch(v.expiresAt);
  uid(v.targetUid);uid(v.issuerUid);
  if(v.schemaVersion!==VERSION||email(v.targetEmail)!==v.targetEmail
    ||v.setupId!==hash([VERSION,'setup',v.operationId,v.invitationHash])
    ||!Number.isSafeInteger(v.version)
    ||(v.version!==1&&v.version!==2)||v.expiresAt<=v.createdAt
    ||v.expiresAt-v.createdAt>900)deny();
  if(v.version===1&&(v.status!=='invitation-reserved'||v.activationAttemptId!==null
    ||v.activationStartedAt!==null||v.enableOutcome!==null))deny();
  if(v.version===2&&(v.status!=='activation-outcome-unknown'
    ||typeof v.activationAttemptId!=='string'||!HEX.test(v.activationAttemptId)
    ||!Number.isSafeInteger(v.activationStartedAt)||v.activationStartedAt<v.createdAt
    ||v.activationStartedAt>=v.expiresAt||v.enableOutcome!=='unknown'))deny();
  if((origin===null)!==(audit3===null))deny();
  if(origin!==null&&(v.operationId!==origin.operationId||v.targetUid!==origin.targetUid
    ||v.targetEmail!==origin.targetEmail||v.targetAuthCreatedAt!==origin.authCreatedAt
    ||v.issuerUid!==origin.issuerUid||!Number.isSafeInteger(audit3.occurredAt)
    ||v.createdAt<audit3.occurredAt
    ||v.createdAt<Math.ceil(origin.authCreatedAt/1000)))deny();
  return v;}
function event(record,name,now,version){return Object.freeze({schemaVersion:VERSION,
  eventId:`${record.setupId}_${version}`,setupId:record.setupId,operationId:record.operationId,
  actorUid:record.issuerUid,transition:name,occurredAt:now,version});}
function reserveEmailSetup(input={}){
  const {origin,createReceipt,currentAuth,audit3,profile,issuer,issuerCurrent,
    invitationSecret,now,existing=null}=input;epoch(now);validateAuthority(issuer,issuerCurrent,now);
  validateOrigin({origin,createReceipt,currentAuth,audit3,profile});secret(invitationSecret);
  if(issuer.uid!==origin.issuerUid||now*1000<origin.authCreatedAt)deny();
  const invitationHash=invitationHashFor(origin.operationId,invitationSecret);
  const setupId=hash([VERSION,'setup',origin.operationId,invitationHash]);
  if(existing!==null){const v=validateCanonicalSetup(existing,{origin,audit3});
    if(v.setupId!==setupId||v.operationId!==origin.operationId
      ||v.targetUid!==origin.targetUid||v.targetEmail!==origin.targetEmail
      ||v.targetAuthCreatedAt!==origin.authCreatedAt||v.issuerUid!==origin.issuerUid
      ||v.invitationHash!==invitationHash||now<v.createdAt||now>=v.expiresAt)return deny();
    return Object.freeze({decision:'OBSERVE_ONLY',setupId,expectedVersion:v.version});}
  const record=Object.freeze({schemaVersion:VERSION,setupId,operationId:origin.operationId,
    targetUid:origin.targetUid,targetEmail:origin.targetEmail,
    targetAuthCreatedAt:origin.authCreatedAt,invitationHash,issuerUid:issuer.uid,
    createdAt:now,expiresAt:now+900,version:1,status:'invitation-reserved',
    activationAttemptId:null,activationStartedAt:null,enableOutcome:null});
  validateCanonicalSetup(record,{origin,audit3});
  return Object.freeze({decision:'RESERVE_EMAIL_SETUP',setupId,expectedVersion:0,
    nextRecord:record,event:event(record,'RESERVE_EMAIL_SETUP',now,1)});
}
function fenceActivationAttempt(input={}){
  const {setup,origin,createReceipt,currentAuth,audit3,profile,issuer,issuerCurrent,
    invitationSecret,activationAttemptId,now}=input;epoch(now);hex(activationAttemptId);
  validateAuthority(issuer,issuerCurrent,now);
  validateOrigin({origin,createReceipt,currentAuth,audit3,profile});secret(invitationSecret);
  const v=validateCanonicalSetup(setup,{origin,audit3});
  const expectedHash=invitationHashFor(origin.operationId,invitationSecret),
    expectedSetupId=hash([VERSION,'setup',origin.operationId,expectedHash]);
  if(v.operationId!==origin.operationId||v.targetUid!==origin.targetUid
    ||v.targetEmail!==origin.targetEmail||v.targetAuthCreatedAt!==origin.authCreatedAt
    ||v.issuerUid!==origin.issuerUid||v.issuerUid!==issuer.uid||v.invitationHash!==expectedHash
    ||v.setupId!==expectedSetupId||now<v.createdAt
    ||now>=v.expiresAt)deny();
  if(v.status==='activation-outcome-unknown'){
    if(v.activationAttemptId!==activationAttemptId)return deny();
    return Object.freeze({decision:'OBSERVE_ONLY',setupId:v.setupId,expectedVersion:2});
  }
  if(v.status!=='invitation-reserved'||v.version!==1||v.activationAttemptId!==null)deny();
  const next=Object.freeze({...v,version:2,status:'activation-outcome-unknown',
    activationAttemptId,activationStartedAt:now,enableOutcome:'unknown'});
  return Object.freeze({decision:'FENCE_ACTIVATION_ATTEMPT',setupId:v.setupId,expectedVersion:1,
    nextRecord:next,event:event(next,'FENCE_ACTIVATION_ATTEMPT',now,2)});
}
module.exports={VERSION,reserveEmailSetup,fenceActivationAttempt,validateCanonicalSetup,snapshotIssuer,
  snapshotCreateReceipt,snapshotIssuerAuth,snapshotTargetAuth,snapshotDisabledOrigin,
  validateAuthority,invitationHashFor};
