'use strict';

// Unwired server seam: never accept a caller-selected session fingerprint.
const crypto=require('crypto');
const VERSION='P9_NEW_STAFF_SESSION_V1';
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const HEX=/^[a-f0-9]{64}$/;
function deny(){const e=new Error('Invitation session denied.');e.code='permission-denied';throw e;}
function uid(v){if(typeof v!=='string'||!UID.test(v))deny();return v;}
function hex(v){if(typeof v!=='string'||!HEX.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function email(v){if(typeof v!=='string'||v.length<3||v.length>254||v!==v.trim()
  ||v!==v.toLowerCase()||/\s/.test(v))deny();
  const parts=v.split('@');
  if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return v;}
function exact(v,keys){if(!v||typeof v!=='object'||Array.isArray(v)
  ||Object.keys(v).sort().join('|')!==[...keys].sort().join('|'))deny();return v;}
function timestamp(v){const ms=Date.parse(v);if(!Number.isFinite(ms)||ms<1000)deny();return Math.floor(ms/1000);}
function timestampMs(v){const ms=Date.parse(v);if(!Number.isSafeInteger(ms)||ms<1000)deny();return ms;}
function fingerprint(token){return crypto.createHash('sha256')
  .update(JSON.stringify([VERSION,'verified-token',token])).digest('hex');}
function invitation(v,stage){
  exact(v,['invitationId','targetUid','targetEmail','targetAuthCreatedAt',
    'createdAt','expiresAt','status','claimFingerprint']);
  hex(v.invitationId);uid(v.targetUid);email(v.targetEmail);epoch(v.targetAuthCreatedAt);
  epoch(v.createdAt);epoch(v.expiresAt);
  if(v.expiresAt<=v.createdAt||v.expiresAt-v.createdAt>900
    ||(stage==='claim'&&(v.status!=='issued'||v.claimFingerprint!==null))
    ||(stage==='confirm'&&(v.status!=='claimed'||!HEX.test(v.claimFingerprint))))deny();
}
function currentUser(v,bound,stage){
  if(!v||typeof v!=='object'||v.uid!==bound.targetUid
    ||email(v.email)!==bound.targetEmail||v.disabled!==false||v.emailVerified!==true
    ||timestampMs(v.metadata?.creationTime)!==bound.targetAuthCreatedAt)deny();
  const factors=v.multiFactor?.enrolledFactors;
  if(stage==='claim'){
    if(Object.hasOwn(v,'multiFactor')||v.multiFactor!==undefined)deny();
    return null;
  }
  if(!Array.isArray(factors)||factors.length!==1)deny();
  const factor=factors[0];
  uid(factor?.uid);
  if(factor.factorId!=='phone')deny();
  return Object.freeze({uid:factor.uid,factorId:'phone',enrolledAt:timestamp(factor.enrollmentTime)});
}
function createNewStaffInvitationSessionPolicy({verifyIdToken,getUser,nowSeconds}={}){
  if(typeof verifyIdToken!=='function'||typeof getUser!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted session dependencies required');
  async function verify({rawIdToken,boundInvitation,stage}={}){
    if(stage!=='claim'&&stage!=='confirm')deny();
    invitation(boundInvitation,stage);
    if(typeof rawIdToken!=='string'||rawIdToken.length<20||rawIdToken.length>8192
      ||! /^(?:[A-Za-z0-9_-]+\.){2}[A-Za-z0-9_-]+$/.test(rawIdToken))deny();
    let now,claims,user;
    try{claims=await verifyIdToken(rawIdToken,true);
      user=await getUser(boundInvitation.targetUid);
      now=nowSeconds();}catch{deny();}
    epoch(now);
    if(!claims||typeof claims!=='object'||uid(claims.uid)!==boundInvitation.targetUid
      ||email(claims.email)!==boundInvitation.targetEmail||claims.email_verified!==true)deny();
    const authTime=epoch(claims.auth_time),issuedAt=epoch(claims.iat),expiresAt=epoch(claims.exp);
    if(authTime>issuedAt||authTime>now+30||issuedAt>now+30
      ||authTime*1000<boundInvitation.targetAuthCreatedAt-30000
      ||expiresAt<=now||now<boundInvitation.createdAt||now>=boundInvitation.expiresAt)deny();
    // Admin UserRecord may omit this field for an account with no validSince.
    // verifyIdToken(raw, true) above is still mandatory for revocation checking.
    if(user?.tokensValidAfterTime!==undefined
      &&authTime<timestamp(user.tokensValidAfterTime))deny();
    if(stage==='claim'&&(Math.max(0,now-authTime)>300||expiresAt<boundInvitation.expiresAt))deny();
    if(!claims.firebase||typeof claims.firebase!=='object'||Array.isArray(claims.firebase)
      ||claims.firebase.sign_in_provider!=='password'
      ||Object.hasOwn(claims.firebase,'sign_in_second_factor')
      ||Object.hasOwn(claims.firebase,'second_factor_identifier'))deny();
    const factor=currentUser(user,boundInvitation,stage);
    if(factor&&(factor.enrolledAt<boundInvitation.createdAt||factor.enrolledAt>now+30))deny();
    const sessionFingerprint=fingerprint(rawIdToken);
    if(stage==='confirm'){
      if(sessionFingerprint!==boundInvitation.claimFingerprint)deny();
      return Object.freeze({sessionFingerprint,factor});
    }
    return Object.freeze({uid:boundInvitation.targetUid,email:boundInvitation.targetEmail,
      emailVerified:true,authTime,issuedAt,revoked:false,secondFactor:false,sessionFingerprint});
  }
  return Object.freeze({verifyForClaim:input=>verify({...input,stage:'claim'}),
    verifyForConfirmation:input=>verify({...input,stage:'confirm'})});
}
module.exports={VERSION,createNewStaffInvitationSessionPolicy};
