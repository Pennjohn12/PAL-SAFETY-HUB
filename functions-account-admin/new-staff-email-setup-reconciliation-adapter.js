'use strict';

// Unwired read-only composition. The request supplies only one operation ID;
// actor and MFA evidence come from trusted server context. Durable evidence is
// reread transaction-fresh after the two Auth reads before pure classification.
const util=require('util');
const setupPolicy=require('./new-staff-email-setup-activation-policy');
const outcomePolicy=require('./new-staff-email-setup-activation-outcome-policy');
const reconciliationPolicy=require('./new-staff-email-setup-reconciliation-policy');

const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const REQUEST_KEYS=['operationId'];
const CONTEXT_KEYS=['uid','email','role','factorType','factorUid','authTime'];
const CLAIM_KEYS=['schemaVersion','operationId','setupId','createdAt'];
const CURRENT_AUTH_KEYS=['uid','email','createdAt','disabled','emailVerified','enrolledFactors'];
const SETUP_AUDIT_KEYS=['schemaVersion','eventId','setupId','operationId','actorUid',
  'transition','occurredAt','version'];

function deny(){const error=Error('New staff email setup reconciliation read denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
// Admission snapshots only. Do not invoke request/context getters or carry a
// caller-owned object across the first asynchronous read. Trusted evidence
// validation below retains its existing policy and receipt contracts.
function snapshotInput(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==keys.length)deny();
  const copy={};
  for(const key of keys){const descriptor=Object.getOwnPropertyDescriptor(value,key);
    if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value'))deny();
    copy[key]=descriptor.value;}
  return Object.freeze(copy);
}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function uid(value){if(typeof value!=='string'||!UID.test(value))deny();return value;}
function frozen(value){if(value===null)return null;
  try{return Object.freeze(structuredClone(value));}catch{deny();}}
function same(left,right){return util.isDeepStrictEqual(left,right);}
function operatorProfile(value,actorUid){
  if(!value||typeof value!=='object'||Array.isArray(value))deny();
  uid(value.uid);if(value.uid!==actorUid||typeof value.email!=='string'
    ||typeof value.role!=='string'
    ||typeof value.accessLevel!=='string'||typeof value.accountState!=='string'
    ||typeof value.disabled!=='boolean')deny();
  return frozen(value);
}
function claim(value,operationId){exact(value,CLAIM_KEYS);hex(value.setupId);
  if(value.schemaVersion!=='P9_EMAIL_SETUP_ORIGIN_CLAIM_V1'
    ||value.operationId!==operationId||!Number.isSafeInteger(value.createdAt))deny();
  return frozen(value);
}
function setupAudit(value,setup,version,transition,occurredAt){
  exact(value,SETUP_AUDIT_KEYS);
  if(value.schemaVersion!==setupPolicy.VERSION||value.eventId!==`${setup.setupId}_${version}`
    ||value.setupId!==setup.setupId||value.operationId!==setup.operationId
    ||value.actorUid!==setup.issuerUid||value.transition!==transition
    ||value.occurredAt!==occurredAt||value.version!==version)deny();
  return frozen(value);
}
function currentOperator(profile,auth){return Object.freeze({uid:profile.uid,role:profile.role,
  accessLevel:profile.accessLevel,accountState:profile.accountState,
  profileDisabled:profile.disabled,authDisabled:auth.disabled,
  emailVerified:auth.emailVerified});}
function snapshotOperatorAuth(value,operator){exact(value,CURRENT_AUTH_KEYS);
  uid(value.uid);if(typeof value.email!=='string'||!Number.isSafeInteger(value.createdAt)
    ||typeof value.disabled!=='boolean'||typeof value.emailVerified!=='boolean'
    ||!Array.isArray(value.enrolledFactors)||value.enrolledFactors.length!==1)deny();
  const factor=exact(value.enrolledFactors[0],['uid','factorId']);uid(factor.uid);
  if(value.uid!==operator.uid||value.email!==operator.email||factor.factorId!=='phone'
    ||operator.factorType!=='phone'||factor.uid!==operator.factorUid)deny();
  return Object.freeze({...value,enrolledFactors:Object.freeze([
    Object.freeze({...factor})])});}

function createNewStaffEmailSetupReconciliationAdapter({db,readCreateReceipt,
  getOperatorAuth,getTargetAuth,nowSeconds}={}){
  if(typeof db?.get!=='function'||typeof db?.runTransaction!=='function'
    ||typeof readCreateReceipt!=='function'||typeof getOperatorAuth!=='function'
    ||typeof getTargetAuth!=='function'||typeof nowSeconds!=='function')
    throw new TypeError('Trusted reconciliation read dependencies required.');

  async function inspect(request,trustedContext){
    let operationId,operator;
    let createReceipt,origin,originAudit,profile,operatorRecord,claimValue,setup,reservationAudit;
    let activationAudit=null,outcome=null,outcomeAudit=null,outcomeId=null;
    try{
      operationId=hex(snapshotInput(request,REQUEST_KEYS).operationId);
      operator=setupPolicy.snapshotIssuer(snapshotInput(trustedContext,CONTEXT_KEYS));
      operatorRecord=operatorProfile(await db.get(`users/${operator.uid}`),operator.uid);
      const operatorAuth=snapshotOperatorAuth(frozen(await getOperatorAuth(operator.uid)),operator);
      if(operatorRecord.email!==operator.email||operatorAuth.uid!==operator.uid
        ||operatorAuth.email!==operator.email)deny();
      setupPolicy.validateAuthority(operator,currentOperator(operatorRecord,operatorAuth),
        nowSeconds());
      createReceipt=setupPolicy.snapshotCreateReceipt(frozen(
        await readCreateReceipt(operationId)));
      origin=frozen(await db.get(`staffSetupProvenance/${operationId}`));
      if(!origin||origin.operationId!==operationId||typeof origin.issuerUid!=='string')deny();
      origin=setupPolicy.snapshotDisabledOrigin({origin,operationId,
        issuerUid:origin.issuerUid,createReceipt});
      originAudit=frozen(await db.get(`staffSetupAudit/${operationId}_3`));
      profile=frozen(await db.get(`users/${origin.targetUid}`));
      claimValue=claim(await db.get(`staffSetupEmailSetupClaims/${operationId}`),operationId);
      setup=frozen(await db.get(`staffSetupEmailSetups/${claimValue.setupId}`));
      outcomePolicy.validateDisabledOriginEvidence({setup,origin,originAudit,profile,
        createReceipt});
      if(claimValue.setupId!==setup.setupId||claimValue.createdAt!==setup.createdAt)deny();
      reservationAudit=setupAudit(await db.get(
        `staffSetupEmailSetupAudit/${setup.setupId}_1`),setup,1,'RESERVE_EMAIL_SETUP',
      setup.createdAt);
      if(setup.version===2){
        activationAudit=setupAudit(await db.get(
          `staffSetupEmailSetupAudit/${setup.setupId}_2`),setup,2,
        'FENCE_ACTIVATION_ATTEMPT',setup.activationStartedAt);
        outcomePolicy.validateActivationOutcomeEvidence({setup,activationAudit,origin,
          originAudit,profile,createReceipt});
        outcomeId=outcomePolicy.outcomeIdFor(setup.setupId,setup.activationAttemptId);
        outcome=frozen(await db.get(`staffSetupEmailSetupOutcomes/${outcomeId}`));
        outcomeAudit=frozen(await db.get(`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`));
      }else if(setup.version===1){
        activationAudit=frozen(await db.get(
          `staffSetupEmailSetupAudit/${setup.setupId}_2`));
        if(activationAudit!==null)deny();
      }else deny();
      const targetAuth=setupPolicy.snapshotTargetAuth(frozen(
        await getTargetAuth(origin.targetUid)));

      return await db.runTransaction(async tx=>{
        if(typeof tx?.get!=='function')deny();
        const reread=async(path,expected)=>{const value=frozen(await tx.get(path));
          if(!same(value,expected))deny();return value;};
        await reread(`staffSetupProvenance/${operationId}`,origin);
        await reread(`staffSetupAudit/${operationId}_3`,originAudit);
        await reread(`users/${origin.targetUid}`,profile);
        await reread(`users/${operator.uid}`,operatorRecord);
        await reread(`staffSetupEmailSetupClaims/${operationId}`,claimValue);
        await reread(`staffSetupEmailSetups/${setup.setupId}`,setup);
        await reread(`staffSetupEmailSetupAudit/${setup.setupId}_1`,reservationAudit);
        if(setup.version===2){
          await reread(`staffSetupEmailSetupAudit/${setup.setupId}_2`,activationAudit);
          await reread(`staffSetupEmailSetupOutcomes/${outcomeId}`,outcome);
          await reread(`staffSetupEmailSetupOutcomeAudit/${outcomeId}_1`,outcomeAudit);
        }else await reread(`staffSetupEmailSetupAudit/${setup.setupId}_2`,null);
        const now=nowSeconds();
        return reconciliationPolicy.classifyEmailSetupReconciliation({operationId,claim:claimValue,
          setup,reservationAudit,activationAudit,outcome,outcomeAudit,origin,originAudit,profile,
          createReceipt,operator,operatorCurrent:currentOperator(operatorRecord,operatorAuth),
          currentAuth:targetAuth,now});
      });
    }catch{deny();}
  }
  return Object.freeze({inspect});
}

module.exports={createNewStaffEmailSetupReconciliationAdapter};
