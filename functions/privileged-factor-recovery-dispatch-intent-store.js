'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const {EVENT_COLLECTION,ENVELOPE_COLLECTION,MANIFEST_COLLECTION,MANIFEST_SCHEMA}=
  require('./privileged-factor-recovery-pending-envelope-store');
const {JOB_COLLECTION}=require('./privileged-factor-recovery-delivery-job-store');
const {RECEIPT_COLLECTION}=require('./privileged-factor-recovery-accepted-receipt-evidence');
const {JOB_SCHEMA,MAX_ATTEMPTS,derivePrivilegedFactorRecoveryDeliveryJobId,derivePrivilegedFactorRecoveryDeliveryIdempotencyKey,
  derivePrivilegedFactorRecoveryRequestId}=require('./privileged-factor-recovery-transport-identity');
const {createPrivilegedFactorRecoveryTransportContract}=require('./privileged-factor-recovery-transport-contract');
const INTENT_COLLECTION='privilegedFactorRecoveryDispatchIntents',INTENT_SCHEMA='P9_RECOVERY_DISPATCH_INTENT_V1';
function deny(){const e=new Error('Privileged factor recovery dispatch intent denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function same(left,right){exact(left,Object.keys(right));for(const key of Object.keys(right))if(left[key]!==right[key])deny();return left;}
function intentId(jobId,attempt){hex(jobId);if(!Number.isSafeInteger(attempt)||attempt<1||attempt>MAX_ATTEMPTS)deny();return crypto.createHash('sha256').update(JSON.stringify(
  [INTENT_SCHEMA,jobId,attempt]),'utf8').digest('hex');}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);}
function manifestExpected(event,set){return{schemaVersion:MANIFEST_SCHEMA,eventId:event.eventId,routeSetId:set[0].routeSetId,
  envelopeCount:set.length,envelopeIds:set.map(row=>row.envelopeId)};}
function manifest(value,expected){exact(value,['schemaVersion','eventId','routeSetId','envelopeCount','envelopeIds']);
  if(value.schemaVersion!==expected.schemaVersion||value.eventId!==expected.eventId||value.routeSetId!==expected.routeSetId
    ||value.envelopeCount!==expected.envelopeCount||!Array.isArray(value.envelopeIds)||value.envelopeIds.length!==expected.envelopeIds.length)deny();
  for(let i=0;i<expected.envelopeIds.length;i++)if(value.envelopeIds[i]!==expected.envelopeIds[i])deny();}
function record(req,envelope,recordedAt){const job=req.job;return Object.freeze({schemaVersion:INTENT_SCHEMA,intentId:intentId(job.jobId,job.attempts),
  eventId:req.event.eventId,envelopeId:envelope.envelopeId,jobId:job.jobId,deliveryIdempotencyKey:req.request.deliveryIdempotencyKey,
  requestId:req.request.requestId,attempt:job.attempts,leaseTokenHash:job.leaseTokenHash,jobCreatedAt:job.createdAt,
  leaseStartedAt:job.leaseStartedAt,leaseExpiresAt:job.leaseExpiresAt,recordedAt});}
function validateIntent(value,event,envelope,job,slot){exact(value,['schemaVersion','intentId','eventId','envelopeId','jobId','deliveryIdempotencyKey',
  'requestId','attempt','leaseTokenHash','jobCreatedAt','leaseStartedAt','leaseExpiresAt','recordedAt']);
  if(value.schemaVersion!==INTENT_SCHEMA||value.intentId!==intentId(job.jobId,slot)||value.eventId!==event.eventId
    ||value.envelopeId!==envelope.envelopeId||value.jobId!==job.jobId||value.attempt!==slot||slot>job.attempts
    ||value.jobCreatedAt!==job.createdAt||value.deliveryIdempotencyKey!==derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope))deny();
  hex(value.leaseTokenHash);epoch(value.jobCreatedAt);epoch(value.leaseStartedAt);epoch(value.leaseExpiresAt);epoch(value.recordedAt);
  if(value.jobCreatedAt<event.createdAt||value.leaseStartedAt<value.jobCreatedAt||value.recordedAt<value.leaseStartedAt
    ||value.recordedAt>value.leaseExpiresAt||value.leaseExpiresAt-value.leaseStartedAt<15||value.leaseExpiresAt-value.leaseStartedAt>300)deny();
  const projection={schemaVersion:JOB_SCHEMA,jobId:job.jobId,attempts:slot,leaseTokenHash:value.leaseTokenHash,
    leaseStartedAt:value.leaseStartedAt,leaseExpiresAt:value.leaseExpiresAt};
  if(value.requestId!==derivePrivilegedFactorRecoveryRequestId(value.deliveryIdempotencyKey,projection))deny();
  if(slot<job.attempts&&value.leaseExpiresAt>=job.leaseStartedAt)deny();
  if(slot===job.attempts&&(value.leaseTokenHash!==job.leaseTokenHash||value.leaseStartedAt!==job.leaseStartedAt
    ||value.leaseExpiresAt!==job.leaseExpiresAt))deny();return value;}
function output(status,id){return Object.freeze({status,intentId:id,automaticRetry:false,dispatchAuthorized:false});}
function createPrivilegedFactorRecoveryDispatchIntentStore(config,...extra){if(extra.length)deny();exact(config,['db','composer','now']);const {db,composer,now}=config;
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!composer||typeof composer.compose!=='function'||typeof now!=='function')deny();
  async function resolve(value){exact(value,['event','envelopeId','job','leaseToken','request']);const event=canonicalEvent(value.event),envelopeId=hex(value.envelopeId),
    set=validatePrivilegedFactorRecoveryDeliveryEnvelopes(await composer.compose(event),event),matches=set.filter(row=>row.envelopeId===envelopeId);
    if(matches.length!==1)deny();const expected=createPrivilegedFactorRecoveryTransportContract({now:()=>value.job.leaseStartedAt}).createRequest({event,
      envelopes:set,envelopeId,job:value.job,leaseToken:value.leaseToken});same(value.request,expected);return{req:{...value,event,envelopeId},set,envelope:matches[0]};}
  function refs(resolved){const {req,set}=resolved,jobId=derivePrivilegedFactorRecoveryDeliveryJobId(req.envelopeId);return{
    event:db.collection(EVENT_COLLECTION).doc(req.event.eventId),manifest:db.collection(MANIFEST_COLLECTION).doc(req.event.eventId),
    envelopes:set.map(row=>db.collection(ENVELOPE_COLLECTION).doc(row.envelopeId)),job:db.collection(JOB_COLLECTION).doc(jobId),
    receipt:db.collection(RECEIPT_COLLECTION).doc(req.request.requestId),intents:Array.from({length:MAX_ATTEMPTS},(_,i)=>
      db.collection(INTENT_COLLECTION).doc(intentId(jobId,i+1)))};}
  async function evidence(tx,resolved,pointers){const {req,set,envelope}=resolved,[eventSnap,manifestSnap,...tail]=await Promise.all([
    tx.get(pointers.event),tx.get(pointers.manifest),...pointers.envelopes.map(ref=>tx.get(ref)),tx.get(pointers.job),tx.get(pointers.receipt),
    ...pointers.intents.map(ref=>tx.get(ref))]);const intentSnaps=tail.splice(set.length+2),receiptSnap=tail.pop(),jobSnap=tail.pop();
    if(!eventSnap.exists||!manifestSnap.exists||tail.some(snap=>!snap.exists)||!jobSnap.exists||receiptSnap.exists)deny();
    same(eventSnap.data(),req.event);manifest(manifestSnap.data(),manifestExpected(req.event,set));for(let i=0;i<set.length;i++)same(tail[i].data(),set[i]);
    same(jobSnap.data(),req.job);const intents=intentSnaps.map((snap,i)=>snap.exists?validateIntent(snap.data(),req.event,envelope,req.job,i+1):null);
    if(intents.filter(Boolean).length>1)deny();return intents;}
  return Object.freeze({register:async(...args)=>{if(args.length!==1)deny();let resolved,pointers;try{resolved=await resolve(args[0]);pointers=refs(resolved);try{
    return await db.runTransaction(async tx=>{const intents=await evidence(tx,resolved,pointers),attempt=resolved.req.job.attempts,current=intents[attempt-1];
      if(intents.slice(attempt).some(Boolean)||(current&&intents.slice(0,attempt-1).some(Boolean)))deny();
      if(intents.slice(0,attempt-1).some(Boolean))return output('RECONCILIATION_REQUIRED',
        intents.find(Boolean).intentId);if(current)return output('EXISTS',current.intentId);const recordedAt=epoch(now());
      if(recordedAt<resolved.req.job.leaseStartedAt||recordedAt>resolved.req.job.leaseExpiresAt)deny();const value=record(resolved.req,resolved.envelope,recordedAt);
      tx.create(pointers.intents[attempt-1],value);return output('CREATED',value.intentId);});}catch{return await db.runTransaction(async tx=>{
      const intents=await evidence(tx,resolved,pointers),attempt=resolved.req.job.attempts;
      if(intents.slice(attempt).some(Boolean)||(intents[attempt-1]&&intents.slice(0,attempt-1).some(Boolean)))deny();
      if(intents.slice(0,attempt-1).some(Boolean))return output('RECONCILIATION_REQUIRED',intents.find(Boolean).intentId);
      const current=intents[attempt-1];if(!current)deny();return output('EXISTS',current.intentId);});}}catch{deny();}}});
}

module.exports={INTENT_COLLECTION,INTENT_SCHEMA,createPrivilegedFactorRecoveryDispatchIntentStore};
