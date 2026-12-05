'use strict';
const policy=require('./new-staff-email-setup-activation-policy');
const HEX=/^[a-f0-9]{64}$/;
const CLAIM_SCHEMA='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1';
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const EVENT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid','transition',
  'occurredAt','version'];
function deny(){const error=Error('New staff email setup transaction denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function snapshotIssuerAuth(value,issuer){
  exact(value,['uid','email','createdAt','disabled','emailVerified','enrolledFactors']);
  if(value.uid!==issuer.uid||value.email!==issuer.email||!Number.isSafeInteger(value.createdAt)
    ||typeof value.disabled!=='boolean'||typeof value.emailVerified!=='boolean'
    ||!Array.isArray(value.enrolledFactors)||value.enrolledFactors.length!==1)deny();
  const factor=exact(value.enrolledFactors[0],['uid','factorId']);
  if(factor.uid!==issuer.factorUid||factor.factorId!=='phone'||issuer.factorType!=='phone')deny();
  return Object.freeze({uid:value.uid,email:value.email,createdAt:value.createdAt,
    disabled:value.disabled,emailVerified:value.emailVerified,
    enrolledFactors:Object.freeze([Object.freeze({uid:factor.uid,factorId:factor.factorId})])});
}
function issuerCurrent(profile,auth,issuer){
  exact(profile,['uid','email','role','accessLevel','accountState','disabled']);
  if(profile.uid!==issuer.uid||profile.email!==issuer.email||auth.uid!==issuer.uid
    ||auth.email!==issuer.email)deny();
  return {uid:issuer.uid,role:profile.role,accessLevel:profile.accessLevel,
    accountState:profile.accountState,profileDisabled:profile.disabled,
    authDisabled:auth.disabled,emailVerified:auth.emailVerified};
}
function sameRecord(left,right){const keys=Object.keys(left);
  return keys.length===Object.keys(right).length&&keys.every(key=>left[key]===right[key]);}
function claim(value,operationId,setupId,createdAt){
  exact(value,CLAIM_KEYS);
  if(value.schemaVersion!==CLAIM_SCHEMA||value.operationId!==operationId
    ||value.setupId!==setupId||value.createdAt!==createdAt)deny();
}
function audit(value,expected){exact(value,EVENT_KEYS);
  for(const key of EVENT_KEYS)if(value[key]!==expected[key])deny();}

function createNewStaffEmailSetupTransactionAdapter(
  {db,getIssuerAuth,getTargetAuth,nowSeconds}={}){
  if(typeof db?.get!=='function'||typeof db?.runTransaction!=='function'
    ||typeof getIssuerAuth!=='function'||typeof getTargetAuth!=='function'
    ||typeof nowSeconds!=='function')throw new TypeError('Trusted email setup dependencies required.');

  async function evidence(operationId,issuer,createReceipt){
    let initial,issuerAuth,target;
    try{initial=await db.get(`staffSetupProvenance/${operationId}`);
      initial=policy.snapshotDisabledOrigin({origin:initial,operationId,
        issuerUid:issuer.uid,createReceipt});
      [issuerAuth,target]=await Promise.all([
        (async()=>snapshotIssuerAuth(await getIssuerAuth(issuer.uid),issuer))(),
        (async()=>policy.snapshotTargetAuth(await getTargetAuth(initial.targetUid)))()
      ]);}catch{deny();}
    return Object.freeze({issuerAuth,target,initial});
  }

  async function reserve({operationId,issuer,createReceipt,invitationSecret}={}){
    hex(operationId);issuer=policy.snapshotIssuer(issuer);
    createReceipt=policy.snapshotCreateReceipt(createReceipt);
    const outside=await evidence(operationId,issuer,createReceipt);
    try{return await db.runTransaction(async tx=>{
      let origin=await tx.get(`staffSetupProvenance/${operationId}`);
      origin=policy.snapshotDisabledOrigin({origin,operationId,
        issuerUid:issuer.uid,createReceipt});
      if(!sameRecord(origin,outside.initial))deny();
      const [audit3,profile,issuerProfile,originClaim]=await Promise.all([
        tx.get(`staffSetupAudit/${operationId}_3`),tx.get(`users/${origin.targetUid}`),
        tx.get(`users/${issuer.uid}`),tx.get(`staffSetupEmailSetupClaims/${operationId}`)]);
      let existing=null,audit1=null,audit2=null;
      if(originClaim!==null){exact(originClaim,CLAIM_KEYS);hex(originClaim.setupId);
        [existing,audit1,audit2]=await Promise.all([
          tx.get(`staffSetupEmailSetups/${originClaim.setupId}`),
          tx.get(`staffSetupEmailSetupAudit/${originClaim.setupId}_1`),
          tx.get(`staffSetupEmailSetupAudit/${originClaim.setupId}_2`)]);}
      const now=nowSeconds();
      const outcome=policy.reserveEmailSetup({origin,createReceipt,currentAuth:outside.target,
        audit3,profile,issuer,issuerCurrent:issuerCurrent(issuerProfile,outside.issuerAuth,issuer),
        invitationSecret,now,existing});
      if(outcome.decision==='OBSERVE_ONLY'){
        if(originClaim===null||existing===null||audit1===null
          ||originClaim.setupId!==outcome.setupId)deny();
        claim(originClaim,operationId,existing.setupId,existing.createdAt);
        audit(audit1,{schemaVersion:policy.VERSION,eventId:`${existing.setupId}_1`,
          setupId:existing.setupId,operationId,actorUid:issuer.uid,
          transition:'RESERVE_EMAIL_SETUP',occurredAt:existing.createdAt,version:1});
        if(existing.version===1&&audit2!==null)deny();
        if(existing.version===2){if(audit2===null)deny();audit(audit2,{schemaVersion:policy.VERSION,
          eventId:`${existing.setupId}_2`,setupId:existing.setupId,operationId,
          actorUid:issuer.uid,transition:'FENCE_ACTIVATION_ATTEMPT',
          occurredAt:existing.activationStartedAt,version:2});}
        return Object.freeze({decision:'OBSERVE_ONLY',operationId,setupId:existing.setupId});
      }
      if(outcome.decision!=='RESERVE_EMAIL_SETUP'||originClaim!==null||existing!==null
        ||audit1!==null||outcome.expectedVersion!==0)deny();
      const nextClaim=Object.freeze({schemaVersion:CLAIM_SCHEMA,operationId,
        setupId:outcome.setupId,createdAt:outcome.nextRecord.createdAt});
      tx.create(`staffSetupEmailSetupClaims/${operationId}`,nextClaim);
      tx.create(`staffSetupEmailSetups/${outcome.setupId}`,outcome.nextRecord);
      tx.create(`staffSetupEmailSetupAudit/${outcome.setupId}_1`,outcome.event);
      return Object.freeze({decision:'RESERVE_EMAIL_SETUP',operationId,setupId:outcome.setupId});
    });}catch{deny();}
  }

  async function fenceActivation({operationId,issuer,createReceipt,invitationSecret,
    activationAttemptId}={}){
    hex(operationId);hex(activationAttemptId);issuer=policy.snapshotIssuer(issuer);
    createReceipt=policy.snapshotCreateReceipt(createReceipt);
    const outside=await evidence(operationId,issuer,createReceipt);
    try{return await db.runTransaction(async tx=>{
      let origin=await tx.get(`staffSetupProvenance/${operationId}`);
      origin=policy.snapshotDisabledOrigin({origin,operationId,
        issuerUid:issuer.uid,createReceipt});
      if(!sameRecord(origin,outside.initial))deny();
      const [audit3,profile,issuerProfile,originClaim]=await Promise.all([
        tx.get(`staffSetupAudit/${operationId}_3`),tx.get(`users/${origin.targetUid}`),
        tx.get(`users/${issuer.uid}`),tx.get(`staffSetupEmailSetupClaims/${operationId}`)]);
      if(originClaim===null)deny();exact(originClaim,CLAIM_KEYS);hex(originClaim.setupId);
      const [setup,audit1,audit2]=await Promise.all([
        tx.get(`staffSetupEmailSetups/${originClaim.setupId}`),
        tx.get(`staffSetupEmailSetupAudit/${originClaim.setupId}_1`),
        tx.get(`staffSetupEmailSetupAudit/${originClaim.setupId}_2`)]);
      if(setup===null||audit1===null)deny();
      claim(originClaim,operationId,setup.setupId,setup.createdAt);
      audit(audit1,{schemaVersion:policy.VERSION,eventId:`${setup.setupId}_1`,
        setupId:setup.setupId,operationId,actorUid:issuer.uid,
        transition:'RESERVE_EMAIL_SETUP',occurredAt:setup.createdAt,version:1});
      const now=nowSeconds();
      const outcome=policy.fenceActivationAttempt({setup,origin,createReceipt,
        currentAuth:outside.target,audit3,profile,issuer,
        issuerCurrent:issuerCurrent(issuerProfile,outside.issuerAuth,issuer),
        invitationSecret,activationAttemptId,now});
      if(outcome.decision==='OBSERVE_ONLY'){
        if(audit2===null)deny();audit(audit2,{schemaVersion:policy.VERSION,
          eventId:`${setup.setupId}_2`,setupId:setup.setupId,operationId,
          actorUid:issuer.uid,transition:'FENCE_ACTIVATION_ATTEMPT',
          occurredAt:setup.activationStartedAt,version:2});
        return Object.freeze({decision:'OBSERVE_ONLY',operationId,setupId:setup.setupId});
      }
      if(outcome.decision!=='FENCE_ACTIVATION_ATTEMPT'||audit2!==null
        ||outcome.expectedVersion!==1)deny();
      tx.update(`staffSetupEmailSetups/${setup.setupId}`,outcome.nextRecord);
      tx.create(`staffSetupEmailSetupAudit/${setup.setupId}_2`,outcome.event);
      return Object.freeze({decision:'FENCE_ACTIVATION_ATTEMPT',operationId,
        setupId:setup.setupId});
    });}catch{deny();}
  }
  return Object.freeze({reserve,fenceActivation});
}
module.exports={createNewStaffEmailSetupTransactionAdapter};
