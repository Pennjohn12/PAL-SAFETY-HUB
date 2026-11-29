'use strict';

const crypto=require('crypto');
const setupPolicy=require('./new-staff-email-setup-activation-policy');
const outcomePolicy=require('./new-staff-email-setup-activation-outcome-policy');
const VERSION='P9_EMAIL_SETUP_INVITATION_POSSESSION_V1';
const HEX=/^[a-f0-9]{64}$/;
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid',
  'transition','occurredAt','version'];
const RECORD_KEYS=['schemaVersion','possessionId','setupId','operationId','targetUid',
  'invitationHash','consumedAt','version','status'];
function deny(){const error=Error('New staff invitation possession denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function possessionIdFor(setupId){hex(setupId);return crypto.createHash('sha256').update(
  JSON.stringify([VERSION,'possession',setupId])).digest('hex');}
function constantHashEqual(left,right){if(!HEX.test(left)||!HEX.test(right))deny();
  if(!crypto.timingSafeEqual(Buffer.from(left,'hex'),Buffer.from(right,'hex')))deny();}
function record(value,setup){exact(value,RECORD_KEYS);
  if(value.schemaVersion!==VERSION||value.possessionId!==possessionIdFor(setup.setupId)
    ||value.setupId!==setup.setupId||value.operationId!==setup.operationId
    ||value.targetUid!==setup.targetUid||value.invitationHash!==setup.invitationHash
    ||!Number.isSafeInteger(value.consumedAt)||value.consumedAt<setup.createdAt
    ||value.consumedAt>=setup.expiresAt||value.version!==1
    ||value.status!=='invitation-possession-confirmed')deny();return value;}
function output(decision,setup,possessionId){return Object.freeze({decision,
  operationId:setup.operationId,setupId:setup.setupId,possessionId,
  invitationPossessionConfirmed:true,emailVerified:false,passwordEstablished:false,
  mfaSatisfied:false,enableAuthorized:false,profileActivationAuthorized:false,
  roleAuthorized:false});}

function consumeInvitationPossession({claim,setup,reservationAudit,activationAudit,origin,
  originAudit,profile,createReceipt,invitationSecret,currentAuth,now,existing=null,
  existingAudit=null}={}){
  if(!Number.isSafeInteger(now))deny();exact(claim,CLAIM_KEYS);
  const bound=outcomePolicy.validateDisabledOriginEvidence({setup,origin,originAudit,profile,
    createReceipt});
  if(bound.version!==1||bound.status!=='invitation-reserved'
    ||claim.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||claim.operationId!==bound.operationId||claim.setupId!==bound.setupId
    ||claim.createdAt!==bound.createdAt||now<bound.createdAt||now>=bound.expiresAt)deny();
  exact(reservationAudit,SETUP_AUDIT_KEYS);
  if(reservationAudit.schemaVersion!==setupPolicy.VERSION
    ||reservationAudit.eventId!==`${bound.setupId}_1`
    ||reservationAudit.setupId!==bound.setupId
    ||reservationAudit.operationId!==bound.operationId
    ||reservationAudit.actorUid!==bound.issuerUid
    ||reservationAudit.transition!=='RESERVE_EMAIL_SETUP'
    ||reservationAudit.occurredAt!==bound.createdAt||reservationAudit.version!==1
    ||activationAudit!==null)deny();
  const auth=setupPolicy.snapshotTargetAuth(currentAuth);
  if(auth.uid!==bound.targetUid||auth.email!==bound.targetEmail
    ||auth.createdAt!==bound.targetAuthCreatedAt||auth.disabled!==true
    ||auth.emailVerified!==false||auth.enrolledFactors.length!==0)deny();
  const supplied=setupPolicy.invitationHashFor(bound.operationId,invitationSecret);
  constantHashEqual(supplied,bound.invitationHash);
  const possessionId=possessionIdFor(bound.setupId);
  if(existing!==null){record(existing,bound);exact(existingAudit,
      ['schemaVersion','eventId','possessionId','setupId','operationId','actorKind',
        'transition','occurredAt','version']);
    if(existingAudit.schemaVersion!==VERSION||existingAudit.eventId!==`${possessionId}_1`
      ||existingAudit.possessionId!==possessionId||existingAudit.setupId!==bound.setupId
      ||existingAudit.operationId!==bound.operationId||existingAudit.actorKind!=='bearer-invitation'
      ||existingAudit.transition!=='CONFIRM_INVITATION_POSSESSION'
      ||existingAudit.occurredAt!==existing.consumedAt||existingAudit.version!==1)deny();
    return output('OBSERVE_ONLY',bound,possessionId);}
  if(existingAudit!==null)deny();
  const nextRecord=Object.freeze({schemaVersion:VERSION,possessionId,setupId:bound.setupId,
    operationId:bound.operationId,targetUid:bound.targetUid,invitationHash:bound.invitationHash,
    consumedAt:now,version:1,status:'invitation-possession-confirmed'});
  record(nextRecord,bound);
  const event=Object.freeze({schemaVersion:VERSION,eventId:`${possessionId}_1`,possessionId,
    setupId:bound.setupId,operationId:bound.operationId,actorKind:'bearer-invitation',
    transition:'CONFIRM_INVITATION_POSSESSION',occurredAt:now,version:1});
  return Object.freeze({...output('CONFIRM_INVITATION_POSSESSION',bound,possessionId),
    nextRecord,event});
}

module.exports={VERSION,possessionIdFor,consumeInvitationPossession};
