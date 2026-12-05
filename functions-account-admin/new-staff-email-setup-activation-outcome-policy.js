'use strict';

const crypto=require('crypto');
const provenance=require('./new-staff-provenance-policy');
const setupPolicy=require('./new-staff-email-setup-activation-policy');

const VERSION='P9_EMAIL_SETUP_ACTIVATION_OUTCOME_V1';
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const PROFILE_KEYS=['schemaVersion','uid','email','role','accessLevel','accountState','disabled',
  'registrationProvenance','staffSetupOperationId','authCreatedAt','createdAt'];
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid','transition',
  'occurredAt','version'];
const ORIGIN_AUDIT_KEYS=['schemaVersion','eventId','operationId','actorUid','transition',
  'occurredAt','version'];
const ACK_KEYS=['source','operationId','setupId','activationAttemptId','uid','email',
  'authCreatedAt','disabled'];
const AUTH_KEYS=['uid','email','createdAt','disabled','emailVerified','enrolledFactors'];
const OUTCOME_KEYS=['schemaVersion','outcomeId','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','activationAttemptId','issuerUid','activationStartedAt','decidedAt',
  'setupWindowExpiresAt','version','status','reason'];
const REASONS=new Set(['ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH','ACTIVATION_DEADLINE_EXPIRED',
  'ENABLE_ACKNOWLEDGEMENT_MISSING','ENABLE_ACKNOWLEDGEMENT_INVALID',
  'CURRENT_AUTH_EVIDENCE_INVALID','CURRENT_AUTH_IDENTITY_DRIFT','CURRENT_AUTH_NOT_ENABLED',
  'CURRENT_AUTH_ALREADY_VERIFIED','CURRENT_AUTH_FACTORS_PRESENT']);

function deny(){const error=Error('New staff email setup activation outcome denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function epoch(value){if(!Number.isSafeInteger(value)||value<1)deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function uid(value){if(typeof value!=='string'||!UID.test(value))deny();return value;}
function email(value){if(typeof value!=='string'||value.length<3||value.length>254
  ||value!==value.trim()||value!==value.toLowerCase()||/\s/.test(value))deny();
  const parts=value.split('@');
  if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return value;}
function hash(parts){return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');}
function outcomeIdFor(setupId,activationAttemptId){
  hex(setupId);hex(activationAttemptId);
  return hash([VERSION,'outcome',setupId,activationAttemptId]);
}

function validateDisabledOriginEvidence({setup,origin,originAudit,profile,createReceipt}={}){
  if(!setup||typeof setup!=='object'||Array.isArray(setup))deny();
  hex(setup.operationId);uid(setup.issuerUid);
  const boundOrigin=setupPolicy.snapshotDisabledOrigin({origin,operationId:setup.operationId,
    issuerUid:setup.issuerUid,createReceipt});

  exact(originAudit,ORIGIN_AUDIT_KEYS);
  if(originAudit.schemaVersion!==provenance.VERSION
    ||originAudit.eventId!==`${setup.operationId}_3`
    ||originAudit.operationId!==setup.operationId||originAudit.actorUid!==setup.issuerUid
    ||originAudit.transition!=='CONFIRM_DISABLED_ORIGIN'||originAudit.version!==3
    ||!Number.isSafeInteger(originAudit.occurredAt)
    ||originAudit.occurredAt<origin.reservedAt||originAudit.occurredAt>origin.reservedAt+300)deny();

  setupPolicy.validateCanonicalSetup(setup,{origin:boundOrigin,audit3:originAudit});
  exact(profile,PROFILE_KEYS);
  if(profile.schemaVersion!=='P9_DISABLED_ORIGIN_PROFILE_V1'||profile.uid!==setup.targetUid
    ||profile.email!==setup.targetEmail||profile.role!=='employee'
    ||profile.accessLevel!=='employee'||profile.accountState!=='new-staff-setup-pending'
    ||profile.disabled!==true||profile.registrationProvenance!=='admin-controlled-disabled-v1'
    ||profile.staffSetupOperationId!==setup.operationId
    ||profile.authCreatedAt!==setup.targetAuthCreatedAt
    ||profile.createdAt!==originAudit.occurredAt)deny();
  return setup;
}

function validateActivationOutcomeEvidence({setup,activationAudit,origin,originAudit,profile,
  createReceipt}={}){
  const bound=validateDisabledOriginEvidence({setup,origin,originAudit,profile,createReceipt});
  if(bound.version!==2||bound.status!=='activation-outcome-unknown'
    ||bound.enableOutcome!=='unknown')deny();

  exact(activationAudit,SETUP_AUDIT_KEYS);
  if(activationAudit.schemaVersion!==setupPolicy.VERSION
    ||activationAudit.eventId!==`${bound.setupId}_2`
    ||activationAudit.setupId!==bound.setupId
    ||activationAudit.operationId!==bound.operationId
    ||activationAudit.actorUid!==bound.issuerUid
    ||activationAudit.transition!=='FENCE_ACTIVATION_ATTEMPT'
    ||activationAudit.occurredAt!==bound.activationStartedAt||activationAudit.version!==2)deny();
  return bound;
}

function validAcknowledgement(value,setup){
  try{
    exact(value,ACK_KEYS);hex(value.operationId);hex(value.setupId);
    hex(value.activationAttemptId);uid(value.uid);email(value.email);epoch(value.authCreatedAt);
    if(value.source!=='acknowledged-updateUser-disabled-false-result'
      ||value.operationId!==setup.operationId||value.setupId!==setup.setupId
      ||value.activationAttemptId!==setup.activationAttemptId||value.uid!==setup.targetUid
      ||value.email!==setup.targetEmail||value.authCreatedAt!==setup.targetAuthCreatedAt
      ||value.disabled!==false)return false;
    return true;
  }catch{return false;}
}

function authReason(value,setup){
  try{
    exact(value,AUTH_KEYS);uid(value.uid);email(value.email);epoch(value.createdAt);
    if(typeof value.disabled!=='boolean'||typeof value.emailVerified!=='boolean'
      ||!Array.isArray(value.enrolledFactors))return 'CURRENT_AUTH_EVIDENCE_INVALID';
  }catch{return 'CURRENT_AUTH_EVIDENCE_INVALID';}
  if(value.uid!==setup.targetUid||value.email!==setup.targetEmail
    ||value.createdAt!==setup.targetAuthCreatedAt)return 'CURRENT_AUTH_IDENTITY_DRIFT';
  if(value.disabled!==false)return 'CURRENT_AUTH_NOT_ENABLED';
  if(value.emailVerified!==false)return 'CURRENT_AUTH_ALREADY_VERIFIED';
  if(value.enrolledFactors.length!==0)return 'CURRENT_AUTH_FACTORS_PRESENT';
  return null;
}

function classify({setup,providerEnableResult,currentAuth,now}){
  const setupWindowExpiresAt=Math.min(setup.expiresAt,setup.activationStartedAt+300);
  if(now<setup.activationStartedAt||now>=setupWindowExpiresAt)
    return {status:'activation-quarantined',reason:'ACTIVATION_DEADLINE_EXPIRED',
      setupWindowExpiresAt};
  if(providerEnableResult===null||providerEnableResult===undefined)
    return {status:'activation-quarantined',reason:'ENABLE_ACKNOWLEDGEMENT_MISSING',
      setupWindowExpiresAt};
  if(!validAcknowledgement(providerEnableResult,setup))
    return {status:'activation-quarantined',reason:'ENABLE_ACKNOWLEDGEMENT_INVALID',
      setupWindowExpiresAt};
  const reason=authReason(currentAuth,setup);
  if(reason)return {status:'activation-quarantined',reason,setupWindowExpiresAt};
  return {status:'enable-acknowledged-setup-window',
    reason:'ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH',setupWindowExpiresAt};
}

function validateOutcome(value){
  exact(value,OUTCOME_KEYS);hex(value.outcomeId);hex(value.setupId);hex(value.operationId);
  uid(value.targetUid);email(value.targetEmail);epoch(value.targetAuthCreatedAt);
  hex(value.activationAttemptId);uid(value.issuerUid);epoch(value.activationStartedAt);
  epoch(value.decidedAt);epoch(value.setupWindowExpiresAt);
  if(value.schemaVersion!==VERSION||value.version!==1
    ||!['enable-acknowledged-setup-window','activation-quarantined'].includes(value.status)
    ||!REASONS.has(value.reason)
    ||(value.status==='enable-acknowledged-setup-window'
      &&value.reason!=='ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH')
    ||(value.status==='activation-quarantined'
      &&value.reason==='ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH'))deny();
  return value;
}

function recordFor(bound,outcomeId,decidedAt,result){
  return Object.freeze({schemaVersion:VERSION,outcomeId,setupId:bound.setupId,
    operationId:bound.operationId,targetUid:bound.targetUid,targetEmail:bound.targetEmail,
    targetAuthCreatedAt:bound.targetAuthCreatedAt,activationAttemptId:bound.activationAttemptId,
    issuerUid:bound.issuerUid,activationStartedAt:bound.activationStartedAt,decidedAt,
    setupWindowExpiresAt:result.setupWindowExpiresAt,version:1,status:result.status,
    reason:result.reason});
}
function sameOutcome(left,right){return OUTCOME_KEYS.every(key=>left[key]===right[key]);}

function decideActivationOutcome(input={}){
  const {setup,activationAudit,origin,originAudit,profile,createReceipt,
    providerEnableResult=null,currentAuth=null,now,existing=null}=input;
  epoch(now);
  const bound=validateActivationOutcomeEvidence({setup,activationAudit,origin,originAudit,profile,
    createReceipt});
  const outcomeId=outcomeIdFor(bound.setupId,bound.activationAttemptId);
  if(existing!==null){const observed=validateOutcome(existing);
    if(now<observed.decidedAt)deny();
    const replayResult=classify({setup:bound,providerEnableResult,currentAuth,
      now:observed.decidedAt});
    const expected=recordFor(bound,outcomeId,observed.decidedAt,replayResult);
    if(!sameOutcome(observed,expected))deny();
    return Object.freeze({decision:'OBSERVE_ONLY',outcomeId,setupWindowConfirmed:false,
      automaticRetry:false,enableAuthorized:false,profileActivationAuthorized:false});
  }
  const result=classify({setup:bound,providerEnableResult,currentAuth,now});
  const nextRecord=recordFor(bound,outcomeId,now,result);
  validateOutcome(nextRecord);
  const transition=result.status==='enable-acknowledged-setup-window'
    ?'CONFIRM_LIMITED_SETUP_WINDOW':'QUARANTINE_ACTIVATION';
  const event=Object.freeze({schemaVersion:VERSION,eventId:`${outcomeId}_1`,outcomeId,
    setupId:bound.setupId,operationId:bound.operationId,actorUid:bound.issuerUid,
    transition,occurredAt:now,version:1,reason:result.reason});
  return Object.freeze({decision:transition,outcomeId,
    setupWindowConfirmed:transition==='CONFIRM_LIMITED_SETUP_WINDOW',automaticRetry:false,
    enableAuthorized:false,profileActivationAuthorized:false,nextRecord,event});
}

module.exports={VERSION,outcomeIdFor,validateDisabledOriginEvidence,
  validateActivationOutcomeEvidence,validateOutcome,decideActivationOutcome};
