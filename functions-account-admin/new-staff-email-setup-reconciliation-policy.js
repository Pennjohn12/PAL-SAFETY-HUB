'use strict';

// Pure, unwired manual-first classification only. No result authorizes an Auth
// mutation, durable repair, profile/role activation, adoption or automatic retry.
const setupPolicy=require('./new-staff-email-setup-activation-policy');
const outcomePolicy=require('./new-staff-email-setup-activation-outcome-policy');

const VERSION='P9_EMAIL_SETUP_RECONCILIATION_V1';
const HEX=/^[a-f0-9]{64}$/;
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid',
  'transition','occurredAt','version'];
const OUTCOME_AUDIT_KEYS=['schemaVersion','eventId','outcomeId','setupId','operationId',
  'actorUid','transition','occurredAt','version','reason'];
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const INPUT_KEYS=['operationId','claim','setup','reservationAudit','activationAudit','outcome',
  'outcomeAudit','origin','originAudit','profile','createReceipt','operator',
  'operatorCurrent','currentAuth','now'];

function deny(){const error=Error('New staff email setup reconciliation denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function same(left,right,keys){return keys.every(key=>left[key]===right[key]);}
function setupAudit(value,setup,version,transition,occurredAt){
  exact(value,SETUP_AUDIT_KEYS);
  const expected={schemaVersion:setupPolicy.VERSION,eventId:`${setup.setupId}_${version}`,
    setupId:setup.setupId,operationId:setup.operationId,actorUid:setup.issuerUid,
    transition,occurredAt,version};
  if(!same(value,expected,SETUP_AUDIT_KEYS))deny();
}
function completeOutcome(outcome,outcomeAudit,setup,deadline,now){
  outcomePolicy.validateOutcome(outcome);
  const outcomeId=outcomePolicy.outcomeIdFor(setup.setupId,setup.activationAttemptId);
  if(outcome.outcomeId!==outcomeId||outcome.setupId!==setup.setupId
    ||outcome.operationId!==setup.operationId||outcome.targetUid!==setup.targetUid
    ||outcome.targetEmail!==setup.targetEmail
    ||outcome.targetAuthCreatedAt!==setup.targetAuthCreatedAt
    ||outcome.activationAttemptId!==setup.activationAttemptId
    ||outcome.issuerUid!==setup.issuerUid
    ||outcome.activationStartedAt!==setup.activationStartedAt
    ||outcome.setupWindowExpiresAt!==deadline||outcome.decidedAt<setup.activationStartedAt
    ||outcome.decidedAt>now)deny();
  if(outcome.status==='enable-acknowledged-setup-window'){
    if(outcome.reason!=='ACKNOWLEDGED_ENABLE_WITH_FRESH_AUTH'
      ||outcome.decidedAt>=deadline)deny();
  }else if(outcome.reason==='ACTIVATION_DEADLINE_EXPIRED'){
    if(outcome.decidedAt<deadline)deny();
  }else if(outcome.decidedAt>=deadline)deny();
  exact(outcomeAudit,OUTCOME_AUDIT_KEYS);
  const transition=outcome.status==='enable-acknowledged-setup-window'
    ?'CONFIRM_LIMITED_SETUP_WINDOW':'QUARANTINE_ACTIVATION';
  const expected={schemaVersion:outcomePolicy.VERSION,eventId:`${outcomeId}_1`,outcomeId,
    setupId:setup.setupId,operationId:setup.operationId,actorUid:setup.issuerUid,
    transition,occurredAt:outcome.decidedAt,version:1,reason:outcome.reason};
  if(!same(outcomeAudit,expected,OUTCOME_AUDIT_KEYS))deny();
  return outcome;
}
function result(decision,setup,currentAuth,deadline){return Object.freeze({
  schemaVersion:VERSION,decision,operationId:setup.operationId,setupId:setup.setupId,
  setupVersion:setup.version,targetUid:setup.targetUid,currentAuthDisabled:currentAuth.disabled,
  deadline,operatorModel:'ONE_FRESH_ADMIN_MFA_MANUAL_FIRST',
  providerQuiescenceEstablished:false,operatorReviewRequired:decision.startsWith('REQUIRE_'),
  enableAuthorized:false,reDisableAuthorized:false,profileActivationAuthorized:false,
  roleActivationAuthorized:false,repairAuthorized:false,adoptionAuthorized:false,
  automaticRetry:false});}

function classifyEmailSetupReconciliation(raw={}){
  exact(raw,INPUT_KEYS);hex(raw.operationId);
  if(!Number.isSafeInteger(raw.now)||raw.now<1)deny();
  const setup=outcomePolicy.validateDisabledOriginEvidence({setup:raw.setup,
    origin:raw.origin,originAudit:raw.originAudit,profile:raw.profile,
    createReceipt:raw.createReceipt});
  if(setup.operationId!==raw.operationId)deny();
  exact(raw.claim,CLAIM_KEYS);
  if(raw.claim.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||raw.claim.operationId!==setup.operationId||raw.claim.setupId!==setup.setupId
    ||raw.claim.createdAt!==setup.createdAt)deny();
  setupAudit(raw.reservationAudit,setup,1,'RESERVE_EMAIL_SETUP',setup.createdAt);
  setupPolicy.validateAuthority(raw.operator,raw.operatorCurrent,raw.now);
  if(raw.operator.uid===setup.targetUid)deny();
  const currentAuth=setupPolicy.snapshotTargetAuth(raw.currentAuth);
  if(currentAuth.uid!==setup.targetUid||currentAuth.email!==setup.targetEmail
    ||currentAuth.createdAt!==setup.targetAuthCreatedAt)deny();

  if(setup.version===1){
    if(raw.activationAudit!==null||raw.outcome!==null||raw.outcomeAudit!==null)deny();
    if(raw.now<setup.createdAt)deny();
    if(!currentAuth.disabled)return result('REQUIRE_UNEXPECTED_ENABLED_REVIEW',setup,
      currentAuth,setup.expiresAt);
    if(raw.now<setup.expiresAt)return result('OBSERVE_ACTIVE_RESERVATION',setup,currentAuth,
      setup.expiresAt);
    return result('REQUIRE_RESERVATION_EXPIRY_REVIEW',setup,currentAuth,setup.expiresAt);
  }

  outcomePolicy.validateActivationOutcomeEvidence({setup,activationAudit:raw.activationAudit,
    origin:raw.origin,originAudit:raw.originAudit,profile:raw.profile,
    createReceipt:raw.createReceipt});
  const deadline=Math.min(setup.expiresAt,setup.activationStartedAt+300);
  if(raw.now<setup.activationStartedAt)deny();
  if((raw.outcome===null)!==(raw.outcomeAudit===null))deny();
  if(raw.outcome===null){
    if(raw.now<deadline)return result(currentAuth.disabled?'OBSERVE_ACTIVE_FENCE_DISABLED'
      :'REQUIRE_ACTIVE_FENCE_ENABLED_REVIEW',setup,currentAuth,deadline);
    return result(currentAuth.disabled?'REQUIRE_EXPIRED_FENCE_QUARANTINE_REVIEW'
      :'REQUIRE_PROVIDER_AMBIGUITY_REVIEW',setup,currentAuth,deadline);
  }
  const outcome=completeOutcome(raw.outcome,raw.outcomeAudit,setup,deadline,raw.now);
  if(outcome.status==='activation-quarantined')return result(currentAuth.disabled
    ?'OBSERVE_QUARANTINED_DISABLED':'REQUIRE_QUARANTINED_ENABLED_REVIEW',setup,currentAuth,
  deadline);
  if(raw.now<deadline)return result(currentAuth.disabled
    ?'OBSERVE_CONFIRMED_WINDOW_DISABLED':'OBSERVE_CONFIRMED_WINDOW',setup,currentAuth,deadline);
  return result('REQUIRE_CONFIRMED_WINDOW_EXPIRY_REVIEW',setup,currentAuth,deadline);
}

module.exports={VERSION,classifyEmailSetupReconciliation};
