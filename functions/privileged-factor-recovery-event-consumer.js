'use strict';

const {validatePrivilegedFactorRecoverySecurityEvent}=
  require('./privileged-factor-recovery-security-event');
const {EVENT_COLLECTION,createPrivilegedFactorRecoveryPendingEnvelopeStore}=
  require('./privileged-factor-recovery-pending-envelope-store');

function deny(){const error=new Error('Privileged factor recovery event consumption denied.');
  error.code='permission-denied';throw error;}
function eventExpected(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();
  return value.eventType==='ROTATION_COMPLETED'
    ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
    :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,
      action:value.action,createdAt:value.createdAt};}
function createPrivilegedFactorRecoveryEventConsumer(config){
  if(!config||typeof config!=='object'||Array.isArray(config)
    ||Object.keys(config).sort().join('|')!=='composer|db')deny();
  const {db,composer}=config;
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'
    ||!composer||typeof composer.compose!=='function')deny();
  let pending;try{pending=createPrivilegedFactorRecoveryPendingEnvelopeStore({db,composer});}catch{deny();}
  return Object.freeze({consume:async input=>{try{
    if(!input||typeof input!=='object'||Array.isArray(input)
      ||Object.keys(input).join('|')!=='eventId'||typeof input.eventId!=='string'
      ||!/^[a-f0-9]{64}$/.test(input.eventId))deny();
    const eventId=input.eventId,ref=db.collection(EVENT_COLLECTION).doc(eventId),snap=await ref.get();
    if(!snap.exists)deny();
    const stored=snap.data(),event=validatePrivilegedFactorRecoverySecurityEvent(stored,eventExpected(stored));
    if(event.eventId!==eventId)deny();
    const result=await pending.persist(event);
    if(!result||typeof result!=='object'||Array.isArray(result)
      ||Object.keys(result).sort().join('|')!=='envelopeCount|routeSetId|status'
      ||!['CREATED','EXISTS'].includes(result.status)
      ||!Number.isSafeInteger(result.envelopeCount)||result.envelopeCount<1||result.envelopeCount>9
      ||typeof result.routeSetId!=='string'||!/^[a-f0-9]{64}$/.test(result.routeSetId))deny();
    return Object.freeze({status:result.status,eventId});
  }catch{deny();}}});
}

module.exports={createPrivilegedFactorRecoveryEventConsumer};
