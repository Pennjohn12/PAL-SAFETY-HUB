'use strict';

// Local injected boundary only. It persists the create-attempt fence and can
// issue one in-process execution authorization. It imports no Firebase SDK and
// never calls an Auth provider from a transaction callback.
const provenance=require('./new-staff-provenance-policy');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
function deny(){const error=new Error('New staff creation fence denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function actor(value){
  exact(value,['uid','email','role','factorType','factorUid','authTime']);
  if(!UID.test(value.uid)||!UID.test(value.factorUid)||!Number.isSafeInteger(value.authTime))deny();
  return value;
}
function current(profile,auth,uid,issuerEmail){
  exact(profile,['uid','email','role','accessLevel','accountState','disabled']);
  exact(auth,['uid','email','disabled','emailVerified']);
  if(profile.uid!==uid||auth.uid!==uid||profile.email!==issuerEmail
    ||auth.email!==issuerEmail)deny();
  return {uid,role:profile.role,accessLevel:profile.accessLevel,
    accountState:profile.accountState,profileDisabled:profile.disabled,
    authDisabled:auth.disabled,emailVerified:auth.emailVerified};
}
function evidence(value,now){return {...value,ageSeconds:Math.max(0,now-value.authTime)};}
function audit(value,record){
  exact(value,['schemaVersion','eventId','operationId','actorUid','transition','occurredAt','version']);
  if(value.schemaVersion!==provenance.VERSION||value.eventId!==`${record.operationId}_2`
    ||value.operationId!==record.operationId||value.actorUid!==record.issuerUid
    ||value.transition!=='FENCE_CREATION'||value.version!==2
    ||!Number.isSafeInteger(value.occurredAt)||value.occurredAt<record.reservedAt
    ||value.occurredAt>record.reservedAt+300)deny();
}
function fenceBinding(record,value){
  return JSON.stringify([
    record.schemaVersion,record.operationId,record.intentFingerprint,record.issuerUid,
    record.targetUid,record.targetEmail,record.intendedRole,record.idempotencyKey,
    record.reservedAt,record.version,record.status,record.authCreatedAt,record.receiptHash,
    record.invitationId,record.claimFingerprint,record.consumedReason,
    value.schemaVersion,value.eventId,value.operationId,value.actorUid,value.transition,
    value.occurredAt,value.version
  ]);
}

function createNewStaffCreationFenceTransactionAdapter({db,getIssuerAuth,nowSeconds}={}){
  if(typeof db?.runTransaction!=='function'||typeof db?.get!=='function'
    ||typeof getIssuerAuth!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted creation-fence dependencies required.');
  const liveTickets=new WeakMap(),usedTickets=new WeakSet();

  async function acquire({operationId,issuer}={}){
    if(typeof operationId!=='string'||!HEX.test(operationId))deny();
    actor(issuer);
    // Auth evidence is acquired outside the Firestore callback. A separately
    // bounded post-commit authorization performs the final fresh read.
    let initialAuth;
    try{initialAuth=await getIssuerAuth(issuer.uid);}catch{deny();}
    try{
      const result=await db.runTransaction(async tx=>{
        if(typeof tx?.get!=='function'||typeof tx.update!=='function'
          ||typeof tx.create!=='function')deny();
        const provenancePath=`staffSetupProvenance/${operationId}`;
        const issuerPath=`users/${issuer.uid}`;
        const auditPath=`staffSetupAudit/${operationId}_2`;
        const record=await tx.get(provenancePath);
        const profile=await tx.get(issuerPath);
        const existingAudit=await tx.get(auditPath);
        const now=nowSeconds();
        const outcome=provenance.fenceCreation({reservation:record,
          issuer:evidence(issuer,now),
          issuerCurrent:current(profile,initialAuth,issuer.uid,issuer.email),now});
        if(outcome.decision==='OBSERVE_ONLY'){
          audit(existingAudit,record);
          return Object.freeze({decision:'OBSERVE_ONLY',operationId});
        }
        if(outcome.decision!=='FENCE_CREATION'||existingAudit!==null&&existingAudit!==undefined
          ||outcome.operationId!==operationId||outcome.nextRecord?.status!=='auth-create-fenced'
          ||outcome.event?.eventId!==`${operationId}_2`)deny();
        tx.update(provenancePath,outcome.nextRecord);
        tx.create(auditPath,outcome.event);
        return Object.freeze({decision:'FENCE_CREATION',operationId,
          targetUid:outcome.nextRecord.targetUid,targetEmail:outcome.nextRecord.targetEmail,
          fenceRecord:outcome.nextRecord,fenceAudit:outcome.event});
      });
      if(result.decision!=='FENCE_CREATION')return result;
      const ticket=Object.freeze({});
      liveTickets.set(ticket,Object.freeze({operationId:result.operationId,
        issuerUid:issuer.uid,targetUid:result.targetUid,targetEmail:result.targetEmail,
        fenceBinding:fenceBinding(result.fenceRecord,result.fenceAudit)}));
      return Object.freeze({decision:result.decision,operationId:result.operationId,
        targetUid:result.targetUid,targetEmail:result.targetEmail,ticket});
    }catch{deny();}
  }

  async function authorizeCreateOnce({ticket,operationId,issuer}={}){
    if(!ticket||!liveTickets.has(ticket)||usedTickets.has(ticket)
      ||typeof operationId!=='string'||!HEX.test(operationId))deny();
    // Consume before awaits. Any uncertainty or failed final read quarantines the
    // attempt; it never makes the ticket reusable.
    const binding=liveTickets.get(ticket);
    usedTickets.add(ticket);actor(issuer);
    if(binding.operationId!==operationId||binding.issuerUid!==issuer.uid)deny();
    const provenancePath=`staffSetupProvenance/${operationId}`;
    let record,profile,auth,fenceAudit,now;
    try{
      [record,profile,auth,fenceAudit]=await Promise.all([
        db.get(provenancePath),db.get(`users/${issuer.uid}`),getIssuerAuth(issuer.uid),
        db.get(`staffSetupAudit/${operationId}_2`)]);
      now=nowSeconds();
    }catch{deny();}
    const outcome=provenance.fenceCreation({reservation:record,
      issuer:evidence(issuer,now),issuerCurrent:current(profile,auth,issuer.uid,issuer.email),now});
    if(outcome.decision!=='OBSERVE_ONLY'||outcome.operationId!==operationId
      ||record.status!=='auth-create-fenced'||record.issuerUid!==issuer.uid
      ||record.targetUid!==binding.targetUid||record.targetEmail!==binding.targetEmail)deny();
    audit(fenceAudit,record);
    if(fenceBinding(record,fenceAudit)!==binding.fenceBinding)deny();
    return Object.freeze({decision:'AUTHORIZE_CREATE_ONCE',operationId,
      targetUid:record.targetUid,targetEmail:record.targetEmail});
  }
  return Object.freeze({acquire,authorizeCreateOnce});
}

module.exports={createNewStaffCreationFenceTransactionAdapter};
