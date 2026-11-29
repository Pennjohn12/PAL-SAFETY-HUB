'use strict';

// Local injected transaction boundary only. No Firebase import or endpoint.
const {createNewStaffMfaCompletionPolicy}=require('./new-staff-mfa-completion-policy');
const {validateInvitationRecord}=require('./privileged-role-setup-invitation-policy');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
function deny(){const e=new Error('New staff completion transaction denied.');e.code='permission-denied';throw e;}
function exact(v,keys){if(!v||typeof v!=='object'||Array.isArray(v)
  ||Object.keys(v).sort().join('|')!==[...keys].sort().join('|'))deny();return v;}
function eventId(id){return `${id}_3`;}
function requireCompletedAudit(invitation,audit){
  exact(audit,['schemaVersion','invitationId','eventId','transition','actorUid','occurredAt','version']);
  if(audit.schemaVersion!=='P9_ROLE_SETUP_INVITE_V1'
    ||audit.invitationId!==invitation.invitationId
    ||audit.eventId!==eventId(invitation.invitationId)
    ||audit.transition!=='FACTOR_CONFIRM'||audit.actorUid!==invitation.targetUid
    ||audit.version!==3||!Number.isSafeInteger(audit.occurredAt)
    ||audit.occurredAt<invitation.claim.claimedAt
    ||audit.occurredAt<invitation.factor.enrolledAt
    ||audit.occurredAt>=invitation.expiresAt)deny();
}
function createNewStaffMfaCompletionTransactionAdapter({db,verifyIdToken,getUser,nowSeconds}={}){
  if(typeof db?.runTransaction!=='function'||typeof verifyIdToken!=='function'
    ||typeof getUser!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted transaction dependencies required');
  async function complete({invitationId,rawIdToken}={}){
    if(typeof invitationId!=='string'||!HEX.test(invitationId))deny();
    try{
      return await db.runTransaction(async tx=>{
        if(typeof tx?.get!=='function'||typeof tx.update!=='function'
          ||typeof tx.create!=='function')deny();
        const invitationPath=`staffSetupInvitations/${invitationId}`;
        const readInvitation=async()=>await tx.get(invitationPath);
        const readTargetProfile=async uid=>{
          if(typeof uid!=='string'||!UID.test(uid))deny();
          return await tx.get(`users/${uid}`);
        };
        const readIssuerCurrent=async uid=>{
          if(typeof uid!=='string'||!UID.test(uid))deny();
          const [profile,auth]=await Promise.all([tx.get(`users/${uid}`),getUser(uid)]);
          if(!profile||!auth||profile.uid!==uid||auth.uid!==uid
            ||typeof profile.email!=='string'||profile.email!==auth.email)deny();
          return {uid,role:profile.role,accessLevel:profile.accessLevel,
            accountState:profile.accountState,profileDisabled:profile.disabled,
            authDisabled:auth.disabled,emailVerified:auth.emailVerified};
        };
        const readProvenance=async id=>{
          if(typeof id!=='string'||!HEX.test(id))deny();
          return await tx.get(`staffSetupProvenance/${id}`);
        };
        const policy=createNewStaffMfaCompletionPolicy({verifyIdToken,getUser,
          readTargetProfile,readIssuerCurrent,readInvitation,readProvenance,nowSeconds});
        let result=await policy.complete({invitationId,rawIdToken});
        const current=validateInvitationRecord(await tx.get(invitationPath));
        if(current.invitationId!==invitationId)deny();
        const auditPath=`staffSetupAudit/${eventId(invitationId)}`;
        const audit=await tx.get(auditPath);
        if(result.decision==='OBSERVE_ONLY'){
          if(current.status!=='factor-confirmed')deny();
          requireCompletedAudit(current,audit);
          result=await policy.complete({invitationId,rawIdToken});
          if(result.decision!=='OBSERVE_ONLY'||result.expectedVersion!==current.version)deny();
          return Object.freeze({decision:'OBSERVE_ONLY',invitationId});
        }
        if(result.decision!=='FACTOR_CONFIRM'||audit!==null&&audit!==undefined)deny();
        // The audit read awaited after the first policy check. Recheck all current
        // Auth/transaction evidence and time immediately before staging writes.
        result=await policy.complete({invitationId,rawIdToken});
        if(result.decision!=='FACTOR_CONFIRM'
          ||result.expectedVersion!==current.version
          ||result.nextRecord?.invitationId!==invitationId
          ||result.event?.eventId!==eventId(invitationId))deny();
        tx.update(invitationPath,result.nextRecord);
        tx.create(auditPath,result.event);
        return Object.freeze({decision:'FACTOR_CONFIRM',invitationId,
          expectedVersion:result.expectedVersion});
      });
    }catch{deny();}
  }
  return Object.freeze({complete});
}
module.exports={createNewStaffMfaCompletionTransactionAdapter};
