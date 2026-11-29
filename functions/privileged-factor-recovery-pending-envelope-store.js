'use strict';

const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const EVENT_COLLECTION='privilegedFactorRecoverySecurityEvents';
const ENVELOPE_COLLECTION='privilegedFactorRecoveryPendingDeliveryEnvelopes';
const MANIFEST_COLLECTION='privilegedFactorRecoveryPendingEnvelopeManifests';
const MANIFEST_SCHEMA='P9_RECOVERY_PENDING_ENVELOPE_MANIFEST_V1';
function deny(){const e=new Error('Privileged factor recovery pending envelope persistence denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);
}
function same(left,right){const keys=Object.keys(right);exact(left,keys);for(const key of keys)if(left[key]!==right[key])deny();return left;}
function manifest(event,expected){return Object.freeze({schemaVersion:MANIFEST_SCHEMA,eventId:event.eventId,routeSetId:expected[0].routeSetId,
  envelopeCount:expected.length,envelopeIds:Object.freeze(expected.map(row=>row.envelopeId))});}
function validateManifest(value,expected){exact(value,['schemaVersion','eventId','routeSetId','envelopeCount','envelopeIds']);
  if(value.schemaVersion!==expected.schemaVersion||value.eventId!==expected.eventId||value.routeSetId!==expected.routeSetId
    ||value.envelopeCount!==expected.envelopeCount||!Array.isArray(value.envelopeIds)||value.envelopeIds.length!==expected.envelopeIds.length)deny();
  for(let index=0;index<expected.envelopeIds.length;index++)if(value.envelopeIds[index]!==expected.envelopeIds[index])deny();return value;}
function createPrivilegedFactorRecoveryPendingEnvelopeStore(config){exact(config,['db','composer']);const {db,composer}=config;
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!composer||typeof composer.compose!=='function')deny();
  return Object.freeze({persist:async(...args)=>{if(args.length!==1)deny();try{const event=canonicalEvent(args[0]),expected=
      validatePrivilegedFactorRecoveryDeliveryEnvelopes(await composer.compose(event),event),eventRef=db.collection(EVENT_COLLECTION).doc(event.eventId),
      expectedManifest=manifest(event,expected),manifestRef=db.collection(MANIFEST_COLLECTION).doc(event.eventId),
      envelopeRefs=expected.map(row=>db.collection(ENVELOPE_COLLECTION).doc(row.envelopeId));return await db.runTransaction(async tx=>{
        const [eventSnap,manifestSnap,...envelopeSnaps]=await Promise.all([tx.get(eventRef),tx.get(manifestRef),...envelopeRefs.map(ref=>tx.get(ref))]);
        if(!eventSnap.exists)deny();validatePrivilegedFactorRecoverySecurityEvent(eventSnap.data(),event.eventType==='ROTATION_COMPLETED'
          ?{eventType:event.eventType,subjectUid:event.subjectUid,generation:event.generation,createdAt:event.createdAt}
          :{eventType:event.eventType,operationId:event.operationId,subjectUid:event.subjectUid,action:event.action,createdAt:event.createdAt});
        const present=envelopeSnaps.filter(snap=>snap.exists).length;if(!manifestSnap.exists){if(present!==0)deny();tx.create(manifestRef,expectedManifest);
          for(let index=0;index<expected.length;index++)tx.create(envelopeRefs[index],expected[index]);
          return Object.freeze({status:'CREATED',envelopeCount:expected.length,routeSetId:expected[0].routeSetId});}
        validateManifest(manifestSnap.data(),expectedManifest);if(present!==expected.length)deny();const stored=
          validatePrivilegedFactorRecoveryDeliveryEnvelopes(envelopeSnaps.map(snap=>snap.data()),event);
        for(let index=0;index<expected.length;index++)same(stored[index],expected[index]);
        return Object.freeze({status:'EXISTS',envelopeCount:expected.length,routeSetId:expected[0].routeSetId});});}catch{deny();}}});
}

module.exports={EVENT_COLLECTION,ENVELOPE_COLLECTION,MANIFEST_COLLECTION,MANIFEST_SCHEMA,
  createPrivilegedFactorRecoveryPendingEnvelopeStore};
