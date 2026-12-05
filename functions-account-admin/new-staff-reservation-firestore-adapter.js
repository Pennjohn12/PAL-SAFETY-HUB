'use strict';

// Local server-only reservation persistence. The email claim uses a trusted
// keyed-HMAC projection; it is a uniqueness index, not anonymization. This
// module imports no Firebase Auth SDK and is not wired to an endpoint.
const provenance=require('./new-staff-provenance-policy');
const crypto=require('crypto');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
const KEY_ID=/^[A-Za-z0-9_-]{1,64}$/;
const EMAIL_SCHEME='hmac-sha256-v1';
const EMAIL_KEY_ID='p9-staff-email-v1';
const EMAIL_CONFIG_SCHEMA='P9_EMAIL_CLAIM_KEY_CONFIG_V1';
const RECORD_KEYS=['schemaVersion','operationId','intentFingerprint','issuerUid','targetUid',
  'targetEmail','intendedRole','idempotencyKey','reservedAt','version','status',
  'authCreatedAt','receiptHash','invitationId','claimFingerprint','consumedReason'];
const EVENT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition',
  'occurredAt','version'];
const EMAIL_KEYS=['schemaVersion','scheme','keyId','digest','operationId','targetUid',
  'intentFingerprint','createdAt'];
const UID_KEYS=['schemaVersion','targetUid','operationId','intentFingerprint','createdAt'];
const CONFIG_KEYS=['schemaVersion','scheme','keyId','keyFingerprint','status'];
function deny(){const error=new Error('New staff reservation denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function same(value,expected,keys){exact(value,keys);
  for(const key of keys)if(value[key]!==expected[key])deny();}
function claim(email,hmacKey){const value=Object.freeze({scheme:EMAIL_SCHEME,
  keyId:EMAIL_KEY_ID,digest:crypto.createHmac('sha256',hmacKey).update(email,'utf8').digest('hex')});
  if(!KEY_ID.test(value.keyId)||!HEX.test(value.digest))deny();return value;}
function keyFingerprint(hmacKey){return crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0','utf8').update(hmacKey).digest('hex');}
function snapshot(input){
  exact(input,['issuer','issuerCurrent','targetEmail','intendedRole','idempotencyKey']);
  exact(input.issuer,['uid','email','role','factorType','factorUid','authTime']);
  exact(input.issuerCurrent,['uid','role','accessLevel','accountState','profileDisabled',
    'authDisabled','emailVerified']);
  return Object.freeze({issuer:Object.freeze({...input.issuer}),
    issuerCurrent:Object.freeze({...input.issuerCurrent}),targetEmail:input.targetEmail,
    intendedRole:input.intendedRole,idempotencyKey:input.idempotencyKey});
}
function policyInput(request,now,existing){return {...request,
  issuer:{...request.issuer,ageSeconds:Math.max(0,now-request.issuer.authTime)},existing,now};}
function doc(firestore,collection,id){
  const ref=firestore.collection(collection)?.doc?.(id);
  if(!ref||ref.path!==`${collection}/${id}`)deny();return ref;
}
async function read(tx,ref){const snapshot=await tx.get(ref);
  if(typeof snapshot?.exists!=='boolean')deny();
  return snapshot.exists?snapshot.data():null;
}

function createNewStaffReservationFirestoreAdapter({firestore,emailHmacKey,nowSeconds}={}){
  if(typeof firestore?.runTransaction!=='function'||typeof firestore?.collection!=='function'
    ||!Buffer.isBuffer(emailHmacKey)||emailHmacKey.length!==32
    ||typeof nowSeconds!=='function')
    throw new TypeError('Trusted reservation dependencies required.');
  const privateEmailKey=Buffer.from(emailHmacKey);
  const privateKeyFingerprint=keyFingerprint(privateEmailKey);

  async function reserve(input){
    const request=snapshot(input),initialNow=nowSeconds();
    // Generate exactly one candidate before the callback. Firestore may rerun
    // callbacks; retries must retain the same reserved UID and event.
    let proposed,emailClaim;
    try{
      proposed=provenance.reserveCreation(policyInput(request,initialNow,null));
      emailClaim=claim(proposed.nextRecord.targetEmail,privateEmailKey);
    }catch{deny();}
    if(proposed.decision!=='CREATE_RESERVATION'||proposed.expectedVersion!==0
      ||proposed.nextRecord?.operationId!==proposed.operationId
      ||proposed.event?.eventId!==`${proposed.operationId}_1`)deny();
    const operationId=proposed.operationId;
    const operationRef=doc(firestore,'staffSetupProvenance',operationId);
    const configRef=doc(firestore,'staffSetupConfig','emailClaimHmacV1');
    const emailRef=doc(firestore,'staffSetupEmailClaims',
      `hmacv1_${emailClaim.digest}`);
    const auditRef=doc(firestore,'staffSetupAudit',`${operationId}_1`);
    // The only UID path that a new reservation may mutate is registered before
    // the transaction begins so fixture and production boundaries can bind it.
    const proposedUidRef=doc(firestore,'staffSetupUidClaims',proposed.nextRecord.targetUid);
    try{return await firestore.runTransaction(async tx=>{
      if(typeof tx?.get!=='function'||typeof tx?.create!=='function')deny();
      const [config,existing]=await Promise.all([read(tx,configRef),read(tx,operationRef)]);
      const expectedConfig=Object.freeze({schemaVersion:EMAIL_CONFIG_SCHEMA,
        scheme:EMAIL_SCHEME,keyId:EMAIL_KEY_ID,keyFingerprint:privateKeyFingerprint,status:'active'});
      same(config,expectedConfig,CONFIG_KEYS);
      const decisionNow=nowSeconds();
      let outcome=proposed;
      if(existing!==null)outcome=provenance.reserveCreation(
        policyInput(request,decisionNow,existing));
      else{
        if(decisionNow<proposed.nextRecord.reservedAt
          ||decisionNow>proposed.nextRecord.reservedAt+300)deny();
        const validation=provenance.reserveCreation(
          policyInput(request,decisionNow,proposed.nextRecord));
        if(validation.decision!=='OBSERVE_ONLY'||validation.operationId!==operationId)deny();
      }
      if(outcome.operationId!==operationId||!outcome.nextRecord&&outcome.decision!=='OBSERVE_ONLY')deny();
      const record=existing===null?proposed.nextRecord:existing;
      if(!UID.test(record.targetUid)||record.operationId!==operationId)deny();
      const uidRef=existing===null?proposedUidRef
        :doc(firestore,'staffSetupUidClaims',record.targetUid);
      const [emailRow,uidRow,auditRow]=await Promise.all([
        read(tx,emailRef),read(tx,uidRef),read(tx,auditRef)
      ]);
      // Nothing asynchronous may occur between this final authority/deadline
      // validation and the create-only writes or bounded observation return.
      const finalNow=nowSeconds();
      const finalValidation=provenance.reserveCreation(
        policyInput(request,finalNow,record));
      if(finalValidation.decision!=='OBSERVE_ONLY'
        ||finalValidation.operationId!==operationId)deny();
      if(existing===null&&(finalNow<record.reservedAt||finalNow>record.reservedAt+300))deny();
      const expectedEmail=Object.freeze({schemaVersion:provenance.VERSION,
        scheme:EMAIL_SCHEME,keyId:emailClaim.keyId,digest:emailClaim.digest,
        operationId,targetUid:record.targetUid,intentFingerprint:record.intentFingerprint,
        createdAt:record.reservedAt});
      const expectedUid=Object.freeze({schemaVersion:provenance.VERSION,
        targetUid:record.targetUid,operationId,intentFingerprint:record.intentFingerprint,
        createdAt:record.reservedAt});
      const expectedAudit=Object.freeze({schemaVersion:provenance.VERSION,
        eventId:`${operationId}_1`,operationId,actorUid:record.issuerUid,
        transition:'CREATE_RESERVATION',occurredAt:record.reservedAt,version:1});
      if(existing!==null){
        if(outcome.decision!=='OBSERVE_ONLY'||outcome.nextRecord!==null
          ||finalValidation.nextRecord!==null
          ||emailRow===null||uidRow===null||auditRow===null)deny();
        same(existing,record,RECORD_KEYS);same(emailRow,expectedEmail,EMAIL_KEYS);
        same(uidRow,expectedUid,UID_KEYS);same(auditRow,expectedAudit,EVENT_KEYS);
        return Object.freeze({decision:'OBSERVE_ONLY',operationId,targetUid:record.targetUid});
      }
      if(outcome.decision!=='CREATE_RESERVATION'||emailRow!==null||uidRow!==null
        ||auditRow!==null)deny();
      same(record,proposed.nextRecord,RECORD_KEYS);
      tx.create(operationRef,record);tx.create(emailRef,expectedEmail);
      same(proposed.event,expectedAudit,EVENT_KEYS);
      tx.create(uidRef,expectedUid);tx.create(auditRef,expectedAudit);
      return Object.freeze({decision:'CREATE_RESERVATION',operationId,
        targetUid:record.targetUid});
    });}catch{deny();}
  }
  return Object.freeze({reserve});
}

module.exports={createNewStaffReservationFirestoreAdapter};
