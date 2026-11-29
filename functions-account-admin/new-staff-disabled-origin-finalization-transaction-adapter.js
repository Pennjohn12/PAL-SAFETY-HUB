'use strict';

// Local, unwired persistence boundary. A caller may supply only the explicit
// acknowledged creation receipt and a matching current disabled Auth snapshot.
// This module has no Auth provider, endpoint, enablement, deletion or lookup.
const crypto=require('crypto');
const provenance=require('./new-staff-provenance-policy');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
const EMAIL_SCHEME='hmac-sha256-v1';
const EMAIL_KEY_ID='p9-staff-email-v1';
const EMAIL_CONFIG_SCHEMA='P9_EMAIL_CLAIM_KEY_CONFIG_V1';
const PROFILE_SCHEMA='P9_DISABLED_ORIGIN_PROFILE_V1';
const RECORD_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const EVENT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition',
  'occurredAt','version'];
const EMAIL_KEYS=['schemaVersion','scheme','keyId','digest','operationId','targetUid',
  'intentFingerprint','createdAt'];
const UID_KEYS=['schemaVersion','targetUid','operationId','intentFingerprint','createdAt'];
const CONFIG_KEYS=['schemaVersion','scheme','keyId','keyFingerprint','status'];
const PROFILE_KEYS=['schemaVersion','uid','email','role','accessLevel','accountState','disabled',
  'registrationProvenance','staffSetupOperationId','authCreatedAt','createdAt'];
function deny(){const error=new Error('New staff disabled-origin finalization denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function same(value,expected,keys){exact(value,keys);
  for(const key of keys)if(value[key]!==expected[key])deny();}
function fingerprint(key){return crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0','utf8').update(key).digest('hex');}
function digest(email,key){return crypto.createHmac('sha256',key).update(email,'utf8').digest('hex');}
function snapshot(input){
  exact(input,['operationId','createReceipt','currentAuth']);
  if(typeof input.operationId!=='string'||!HEX.test(input.operationId))deny();
  exact(input.createReceipt,['source','operationId','uid','email','authCreatedAt']);
  exact(input.currentAuth,['uid','email','createdAt','disabled','emailVerified','enrolledFactors']);
  if(!Array.isArray(input.currentAuth.enrolledFactors))deny();
  return Object.freeze({operationId:input.operationId,
    createReceipt:Object.freeze({...input.createReceipt}),
    currentAuth:Object.freeze({...input.currentAuth,
      enrolledFactors:Object.freeze([...input.currentAuth.enrolledFactors])})});
}
function v1Audit(record,value){const expected={schemaVersion:provenance.VERSION,
  eventId:`${record.operationId}_1`,operationId:record.operationId,actorUid:record.issuerUid,
  transition:'CREATE_RESERVATION',occurredAt:record.reservedAt,version:1};
  same(value,expected,EVENT_KEYS);
}
function v2Audit(record,value){exact(value,EVENT_KEYS);
  if(value.schemaVersion!==provenance.VERSION||value.eventId!==`${record.operationId}_2`
    ||value.operationId!==record.operationId||value.actorUid!==record.issuerUid
    ||value.transition!=='FENCE_CREATION'||value.version!==2
    ||!Number.isSafeInteger(value.occurredAt)||value.occurredAt<record.reservedAt
    ||value.occurredAt>record.reservedAt+300)deny();
}
function v3Audit(record,value){exact(value,EVENT_KEYS);
  if(value.schemaVersion!==provenance.VERSION||value.eventId!==`${record.operationId}_3`
    ||value.operationId!==record.operationId||value.actorUid!==record.issuerUid
    ||value.transition!=='CONFIRM_DISABLED_ORIGIN'||value.version!==3
    ||!Number.isSafeInteger(value.occurredAt)||value.occurredAt<record.reservedAt
    ||value.occurredAt>record.reservedAt+300)deny();
}
function profile(record,createdAt){return Object.freeze({schemaVersion:PROFILE_SCHEMA,
  uid:record.targetUid,email:record.targetEmail,role:'employee',accessLevel:'employee',
  accountState:'new-staff-setup-pending',disabled:true,
  registrationProvenance:'admin-controlled-disabled-v1',
  staffSetupOperationId:record.operationId,authCreatedAt:record.authCreatedAt,createdAt});}

function createNewStaffDisabledOriginFinalizationTransactionAdapter(
  {db,emailHmacKey,nowSeconds}={}){
  if(typeof db?.runTransaction!=='function'||!Buffer.isBuffer(emailHmacKey)
    ||emailHmacKey.length!==32||typeof nowSeconds!=='function')
    throw new TypeError('Trusted disabled-origin finalization dependencies required.');
  const privateKey=Buffer.from(emailHmacKey),privateFingerprint=fingerprint(privateKey);

  async function finalize(input){
    let request;try{request=snapshot(input);}catch{deny();}
    try{return await db.runTransaction(async tx=>{
      if(typeof tx?.get!=='function'||typeof tx?.update!=='function'
        ||typeof tx?.create!=='function')deny();
      const operationPath=`staffSetupProvenance/${request.operationId}`;
      const record=await tx.get(operationPath);
      // The shared policy validates the canonical operation and supplied
      // evidence before any value from that record can select another path.
      const preliminaryNow=nowSeconds();
      const preliminary=provenance.confirmDisabledCreation({fenced:record,
        createReceipt:request.createReceipt,currentAuth:request.currentAuth,now:preliminaryNow});
      exact(record,RECORD_KEYS);
      if(record.operationId!==request.operationId||preliminary.operationId!==request.operationId
        ||!UID.test(record.targetUid)
        ||!['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY'].includes(preliminary.decision))deny();
      const emailDigest=digest(record.targetEmail,privateKey);
      const paths={config:'staffSetupConfig/emailClaimHmacV1',
        email:`staffSetupEmailClaims/hmacv1_${emailDigest}`,
        uid:`staffSetupUidClaims/${record.targetUid}`,
        audit1:`staffSetupAudit/${record.operationId}_1`,
        audit2:`staffSetupAudit/${record.operationId}_2`,
        audit3:`staffSetupAudit/${record.operationId}_3`,profile:`users/${record.targetUid}`};
      const [config,emailClaim,uidClaim,audit1,audit2,audit3,existingProfile]=await Promise.all([
        tx.get(paths.config),tx.get(paths.email),tx.get(paths.uid),tx.get(paths.audit1),
        tx.get(paths.audit2),tx.get(paths.audit3),tx.get(paths.profile)]);
      same(config,{schemaVersion:EMAIL_CONFIG_SCHEMA,scheme:EMAIL_SCHEME,keyId:EMAIL_KEY_ID,
        keyFingerprint:privateFingerprint,status:'active'},CONFIG_KEYS);
      same(emailClaim,{schemaVersion:provenance.VERSION,scheme:EMAIL_SCHEME,keyId:EMAIL_KEY_ID,
        digest:emailDigest,operationId:record.operationId,targetUid:record.targetUid,
        intentFingerprint:record.intentFingerprint,createdAt:record.reservedAt},EMAIL_KEYS);
      same(uidClaim,{schemaVersion:provenance.VERSION,targetUid:record.targetUid,
        operationId:record.operationId,intentFingerprint:record.intentFingerprint,
        createdAt:record.reservedAt},UID_KEYS);
      v1Audit(record,audit1);v2Audit(record,audit2);
      // This is deliberately the final operation after every awaited read.
      // Nothing asynchronous may occur between this policy decision and writes.
      const finalNow=nowSeconds();
      const outcome=provenance.confirmDisabledCreation({fenced:record,
        createReceipt:request.createReceipt,currentAuth:request.currentAuth,now:finalNow});
      if(outcome.operationId!==record.operationId)deny();
      if(outcome.decision==='OBSERVE_ONLY'){
        if(record.status!=='disabled-origin-confirmed'||record.version!==3
          ||outcome.nextRecord!==null||audit3===null||existingProfile===null)deny();
        v3Audit(record,audit3);same(existingProfile,profile(record,audit3.occurredAt),PROFILE_KEYS);
        return Object.freeze({decision:'OBSERVE_ONLY',operationId:record.operationId,
          targetUid:record.targetUid});
      }
      if(outcome.decision!=='CONFIRM_DISABLED_ORIGIN'||record.status!=='auth-create-fenced'
        ||record.version!==2||outcome.expectedVersion!==2
        ||outcome.nextRecord?.status!=='disabled-origin-confirmed'
        ||outcome.nextRecord?.version!==3||outcome.event?.eventId!==`${record.operationId}_3`
        ||audit3!==null||existingProfile!==null)deny();
      v3Audit(outcome.nextRecord,outcome.event);
      const expectedProfile=profile(outcome.nextRecord,outcome.event.occurredAt);
      tx.update(operationPath,outcome.nextRecord);
      tx.create(paths.audit3,outcome.event);
      tx.create(paths.profile,expectedProfile);
      return Object.freeze({decision:'CONFIRM_DISABLED_ORIGIN',operationId:record.operationId,
        targetUid:record.targetUid});
    });}catch{deny();}
  }
  return Object.freeze({finalize});
}

module.exports={createNewStaffDisabledOriginFinalizationTransactionAdapter};
