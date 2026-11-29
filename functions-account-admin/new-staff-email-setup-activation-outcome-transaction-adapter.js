'use strict';

const setupPolicy=require('./new-staff-email-setup-activation-policy');
const outcomePolicy=require('./new-staff-email-setup-activation-outcome-policy');

const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid',
  'transition','occurredAt','version'];
const OUTCOME_KEYS=['schemaVersion','outcomeId','setupId','operationId','targetUid','targetEmail',
  'targetAuthCreatedAt','activationAttemptId','issuerUid','activationStartedAt','decidedAt',
  'setupWindowExpiresAt','version','status','reason'];
const OUTCOME_AUDIT_KEYS=['schemaVersion','eventId','outcomeId','setupId','operationId',
  'actorUid','transition','occurredAt','version','reason'];

function deny(){const error=Error('New staff email setup activation outcome transaction denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function uid(value){if(typeof value!=='string'||!UID.test(value))deny();return value;}
function same(left,right,keys){return keys.every(key=>left[key]===right[key]);}
function snapshotInjected(value){
  if(value===null||value===undefined)return null;
  try{if(!value||typeof value!=='object'||Array.isArray(value))
      return Object.freeze({source:'invalid-injected-provider-evidence'});
    return Object.freeze({...value});}catch{return Object.freeze({source:'invalid-injected-provider-evidence'});}
}
function validateClaim(value,operationId){
  exact(value,CLAIM_KEYS);hex(value.setupId);
  if(value.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||value.operationId!==operationId||!Number.isSafeInteger(value.createdAt))deny();
  return value;
}
function validateSetupAudit(value,setup,version,transition,occurredAt){
  exact(value,SETUP_AUDIT_KEYS);
  if(value.schemaVersion!==setupPolicy.VERSION||value.eventId!==`${setup.setupId}_${version}`
    ||value.setupId!==setup.setupId||value.operationId!==setup.operationId
    ||value.actorUid!==setup.issuerUid||value.transition!==transition
    ||value.occurredAt!==occurredAt||value.version!==version)deny();
}
function validateStoredOutcome(value,expectedId){
  exact(value,OUTCOME_KEYS);hex(value.outcomeId);
  if(value.outcomeId!==expectedId||value.schemaVersion!==outcomePolicy.VERSION)deny();
  return value;
}
function validateOutcomeAudit(value,record){
  exact(value,OUTCOME_AUDIT_KEYS);
  const transition=record.status==='enable-acknowledged-setup-window'
    ?'CONFIRM_LIMITED_SETUP_WINDOW':'QUARANTINE_ACTIVATION';
  const expected={schemaVersion:outcomePolicy.VERSION,eventId:`${record.outcomeId}_1`,
    outcomeId:record.outcomeId,setupId:record.setupId,operationId:record.operationId,
    actorUid:record.issuerUid,transition,occurredAt:record.decidedAt,version:1,
    reason:record.reason};
  if(!same(value,expected,OUTCOME_AUDIT_KEYS))deny();
}

function createNewStaffEmailSetupActivationOutcomeTransactionAdapter(
  {db,getTargetAuth,nowSeconds}={}){
  if(typeof db?.get!=='function'||typeof db?.runTransaction!=='function'
    ||typeof getTargetAuth!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted activation outcome dependencies required.');

  async function decide({operationId,issuerUid,createReceipt,providerEnableResult=null}={}){
    hex(operationId);uid(issuerUid);
    createReceipt=setupPolicy.snapshotCreateReceipt(createReceipt);
    providerEnableResult=snapshotInjected(providerEnableResult);
    let initial,currentAuth;
    try{
      initial=await db.get(`staffSetupProvenance/${operationId}`);
      initial=setupPolicy.snapshotDisabledOrigin({origin:initial,operationId,issuerUid,
        createReceipt});
      currentAuth=setupPolicy.snapshotTargetAuth(await getTargetAuth(initial.targetUid));
    }catch{deny();}

    try{return await db.runTransaction(async tx=>{
      let origin=await tx.get(`staffSetupProvenance/${operationId}`);
      origin=setupPolicy.snapshotDisabledOrigin({origin,operationId,issuerUid,createReceipt});
      if(!same(origin,initial,Object.keys(initial)))deny();
      const [originAudit,profile,claimValue]=await Promise.all([
        tx.get(`staffSetupAudit/${operationId}_3`),tx.get(`users/${origin.targetUid}`),
        tx.get(`staffSetupEmailSetupClaims/${operationId}`)]);
      const claim=validateClaim(claimValue,operationId);
      const [setup,audit1,activationAudit]=await Promise.all([
        tx.get(`staffSetupEmailSetups/${claim.setupId}`),
        tx.get(`staffSetupEmailSetupAudit/${claim.setupId}_1`),
        tx.get(`staffSetupEmailSetupAudit/${claim.setupId}_2`)]);
      setupPolicy.validateCanonicalSetup(setup,{origin,audit3:originAudit});
      if(setup.version!==2||setup.status!=='activation-outcome-unknown'
        ||setup.enableOutcome!=='unknown'||claim.setupId!==setup.setupId
        ||claim.createdAt!==setup.createdAt)deny();
      validateSetupAudit(audit1,setup,1,'RESERVE_EMAIL_SETUP',setup.createdAt);
      validateSetupAudit(activationAudit,setup,2,'FENCE_ACTIVATION_ATTEMPT',
        setup.activationStartedAt);
      outcomePolicy.validateActivationOutcomeEvidence({setup,activationAudit,origin,
        originAudit,profile,createReceipt});

      const outcomeId=outcomePolicy.outcomeIdFor(setup.setupId,setup.activationAttemptId);
      const [existing,existingAudit]=await Promise.all([
        tx.get(`staffSetupEmailSetupOutcomes/${outcomeId}`),
        tx.get(`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`)]);
      const now=nowSeconds();
      const outcome=outcomePolicy.decideActivationOutcome({setup,activationAudit,origin,
        originAudit,profile,createReceipt,providerEnableResult,currentAuth,now,
        existing});
      if(outcome.decision==='OBSERVE_ONLY'){
        if(existing===null||existingAudit===null)deny();
        validateStoredOutcome(existing,outcomeId);validateOutcomeAudit(existingAudit,existing);
        return Object.freeze({decision:'OBSERVE_ONLY',operationId,setupId:setup.setupId,
          outcomeId,setupWindowConfirmed:false});
      }
      if(existing!==null||existingAudit!==null
        ||!['CONFIRM_LIMITED_SETUP_WINDOW','QUARANTINE_ACTIVATION'].includes(outcome.decision)
        ||outcome.outcomeId!==outcomeId||outcome.setupWindowConfirmed
          !==(outcome.decision==='CONFIRM_LIMITED_SETUP_WINDOW'))deny();
      tx.create(`staffSetupEmailSetupOutcomes/${outcomeId}`,outcome.nextRecord);
      tx.create(`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`,outcome.event);
      return Object.freeze({decision:outcome.decision,operationId,setupId:setup.setupId,
        outcomeId,setupWindowConfirmed:outcome.setupWindowConfirmed});
    });}catch{deny();}
  }
  return Object.freeze({decide});
}

module.exports={createNewStaffEmailSetupActivationOutcomeTransactionAdapter};
