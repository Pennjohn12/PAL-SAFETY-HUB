'use strict';

// Pure injected-reader contract. The future adapter must transactionally reread
// and atomically CAS the invitation, consumed marker and immutable audit event.
const {confirmInvitation,validateInvitationRecord}=require('./privileged-role-setup-invitation-policy');
const {requireConsumedClaimBinding}=require('./new-staff-provenance-policy');
const VERSION='P9_NEW_STAFF_FRESH_MFA_COMPLETION_V1';
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
function deny(){const e=new Error('New staff MFA completion denied.');e.code='permission-denied';throw e;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function email(v){if(typeof v!=='string'||v.length<3||v.length>254||v!==v.trim()
  ||v!==v.toLowerCase()||/\s/.test(v))deny();
  const parts=v.split('@');
  if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return v;}
function seconds(v){const ms=Date.parse(v);if(!Number.isFinite(ms)||ms<1000)deny();return Math.floor(ms/1000);}
function millis(v){const ms=Date.parse(v);if(!Number.isSafeInteger(ms)||ms<1000)deny();return ms;}
function target(profile,user,invitation){
  if(!profile||typeof profile!=='object'||Array.isArray(profile)
    ||!user||typeof user!=='object'||Array.isArray(user)
    ||profile.uid!==invitation.targetUid||user.uid!==invitation.targetUid
    ||email(profile.email)!==invitation.targetEmail||email(user.email)!==invitation.targetEmail
    ||millis(user.metadata?.creationTime)!==invitation.targetAuthCreatedAt
    ||profile.role!=='employee'||profile.accessLevel!=='employee'
    ||profile.accountState!=='active'||profile.disabled!==false
    ||user.disabled!==false||user.emailVerified!==true)deny();
  const factors=user.multiFactor?.enrolledFactors;
  if(!Array.isArray(factors)||factors.length!==1)deny();
  const factor=factors[0];
  if(!factor||typeof factor.uid!=='string'||!UID.test(factor.uid)
    ||factor.factorId!=='phone')deny();
  return Object.freeze({uid:invitation.targetUid,email:invitation.targetEmail,
    role:'employee',accessLevel:'employee',accountState:'active',profileDisabled:false,
    authUid:user.uid,authEmail:user.email,authDisabled:false,emailVerified:true,
    authCreatedAt:invitation.targetAuthCreatedAt,
    enrolledFactors:[Object.freeze({uid:factor.uid,factorId:'phone',
      enrolledAt:seconds(factor.enrollmentTime)})]});
}
function createNewStaffMfaCompletionPolicy({verifyIdToken,getUser,readTargetProfile,
  readIssuerCurrent,readInvitation,readProvenance,nowSeconds}={}){
  if([verifyIdToken,getUser,readTargetProfile,readIssuerCurrent,readInvitation,
    readProvenance,nowSeconds].some(fn=>typeof fn!=='function'))
    throw new TypeError('Trusted completion dependencies required');
  async function complete({invitationId,rawIdToken}={}){
    if(typeof invitationId!=='string'||!HEX.test(invitationId)
      ||typeof rawIdToken!=='string'||rawIdToken.length<20||rawIdToken.length>8192
      ||!/^(?:[A-Za-z0-9_-]+\.){2}[A-Za-z0-9_-]+$/.test(rawIdToken))deny();
    try{
      const invitation=await readInvitation(invitationId);
      validateInvitationRecord(invitation);
      if(invitation.invitationId!==invitationId
        ||!['claimed','factor-confirmed'].includes(invitation.status)
        ||!invitation.claim)deny();
      const claims=await verifyIdToken(rawIdToken,true);
      if(!claims||typeof claims!=='object'||Array.isArray(claims)
        ||claims.uid!==invitation.targetUid||email(claims.email)!==invitation.targetEmail
        ||claims.email_verified!==true||!claims.firebase
        ||typeof claims.firebase!=='object'||Array.isArray(claims.firebase)
        ||claims.firebase.sign_in_provider!=='password'
        ||claims.firebase.sign_in_second_factor!=='phone'
        ||typeof claims.firebase.second_factor_identifier!=='string'
        ||!UID.test(claims.firebase.second_factor_identifier))deny();
      const [user,profile,issuerCurrent,provenance]=await Promise.all([
        getUser(invitation.targetUid),readTargetProfile(invitation.targetUid),
        readIssuerCurrent(invitation.issuerUid),readProvenance(invitation.provenanceId)]);
      const now=epoch(nowSeconds()); // After the final awaited evidence.
      requireConsumedClaimBinding({provenance,invitation});
      const current=target(profile,user,invitation);
      if(claims.firebase.second_factor_identifier!==current.enrolledFactors[0].uid)deny();
      const authTime=epoch(claims.auth_time),issuedAt=epoch(claims.iat),expiresAt=epoch(claims.exp);
      const enrolledAt=current.enrolledFactors[0].enrolledAt;
      if(now<invitation.createdAt||now>=invitation.expiresAt||expiresAt<=now
        ||authTime>issuedAt||issuedAt>now||authTime>now||enrolledAt>now
        ||now-authTime>300||authTime<invitation.claim.claimedAt
        ||authTime<enrolledAt||enrolledAt<invitation.claim.claimedAt
        ||authTime*1000<invitation.targetAuthCreatedAt-30000)deny();
      if(user.tokensValidAfterTime!==undefined
        &&authTime<seconds(user.tokensValidAfterTime))deny();
      const result=confirmInvitation({invitation,target:current,issuerCurrent,
        claimFingerprint:invitation.claim.sessionFingerprint,now});
      return Object.freeze({schemaVersion:VERSION,decision:result.decision,
        invitationId:result.invitationId,expectedVersion:result.expectedVersion,
        nextRecord:result.nextRecord,event:result.event});
    }catch{deny();}
  }
  return Object.freeze({complete});
}
module.exports={VERSION,createNewStaffMfaCompletionPolicy};
