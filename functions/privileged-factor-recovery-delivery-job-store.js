'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const {EVENT_COLLECTION,ENVELOPE_COLLECTION,MANIFEST_COLLECTION,MANIFEST_SCHEMA}=
  require('./privileged-factor-recovery-pending-envelope-store');
const {RECEIPT_COLLECTION,validatePrivilegedFactorRecoveryAcceptedReceipt}=
  require('./privileged-factor-recovery-accepted-receipt-evidence');
const {JOB_SCHEMA,MAX_ATTEMPTS,derivePrivilegedFactorRecoveryDeliveryJobId,derivePrivilegedFactorRecoveryDeliveryIdempotencyKey,
  derivePrivilegedFactorRecoveryRequestId}=require('./privileged-factor-recovery-transport-identity');
const JOB_COLLECTION='privilegedFactorRecoveryDeliveryJobs';
function deny(){const e=new Error('Privileged factor recovery delivery job denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function token(v){if(typeof v!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(v))deny();return v;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);
}
function eventExpected(event){return event.eventType==='ROTATION_COMPLETED'
  ?{eventType:event.eventType,subjectUid:event.subjectUid,generation:event.generation,createdAt:event.createdAt}
  :{eventType:event.eventType,operationId:event.operationId,subjectUid:event.subjectUid,action:event.action,createdAt:event.createdAt};}
function tokenHash(jobId,envelopeId,value){return crypto.createHash('sha256').update(JSON.stringify(
  [JOB_SCHEMA,jobId,envelopeId,token(value)]),'utf8').digest('hex');}
function sameHash(left,right){return crypto.timingSafeEqual(Buffer.from(hex(left),'hex'),Buffer.from(hex(right),'hex'));}
function same(left,right){const keys=Object.keys(right);exact(left,keys);for(const key of keys)if(left[key]!==right[key])deny();return left;}
function manifestExpected(event,set){return{schemaVersion:MANIFEST_SCHEMA,eventId:event.eventId,routeSetId:set[0].routeSetId,
  envelopeCount:set.length,envelopeIds:set.map(row=>row.envelopeId)};}
function validateManifest(value,expected){exact(value,['schemaVersion','eventId','routeSetId','envelopeCount','envelopeIds']);
  if(value.schemaVersion!==expected.schemaVersion||value.eventId!==expected.eventId||value.routeSetId!==expected.routeSetId
    ||value.envelopeCount!==expected.envelopeCount||!Array.isArray(value.envelopeIds)||value.envelopeIds.length!==expected.envelopeIds.length)deny();
  for(let index=0;index<expected.envelopeIds.length;index++)if(value.envelopeIds[index]!==expected.envelopeIds[index])deny();return value;}
function validateJob(value,envelope){exact(value,['schemaVersion','jobId','envelopeId','eventId','routeSetId','routeBindingId','recipientUid','audience',
  'status','attempts','maxAttempts','leaseTokenHash','leaseStartedAt','leaseExpiresAt','createdAt','updatedAt','deliveredAt','failedAt',
  'deliveryIdempotencyKey','receiptRequestId','providerRef','acceptedAt']);
  if(value.schemaVersion!==JOB_SCHEMA||value.jobId!==derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId)
    ||value.envelopeId!==envelope.envelopeId||value.eventId!==envelope.eventId||value.routeSetId!==envelope.routeSetId
    ||value.routeBindingId!==envelope.routeBindingId||value.recipientUid!==envelope.recipientUid||value.audience!==envelope.audience
    ||!['pending','leased','delivered','failed'].includes(value.status)||!Number.isSafeInteger(value.attempts)||value.attempts<0
    ||value.attempts>MAX_ATTEMPTS||value.maxAttempts!==MAX_ATTEMPTS)deny();epoch(value.createdAt);epoch(value.updatedAt);
  if(value.createdAt<envelope.createdAt||value.updatedAt<value.createdAt)deny();const noReceipt=value.deliveryIdempotencyKey===null&&value.receiptRequestId===null
    &&value.providerRef===null&&value.acceptedAt===null;if(value.status==='pending'){if(value.attempts!==0||value.leaseTokenHash!==null
    ||value.leaseStartedAt!==null||value.leaseExpiresAt!==null||value.deliveredAt!==null||value.failedAt!==null||value.updatedAt!==value.createdAt||!noReceipt)deny();}
  else{hex(value.leaseTokenHash);epoch(value.leaseStartedAt);epoch(value.leaseExpiresAt);const duration=value.leaseExpiresAt-value.leaseStartedAt;
    if(value.attempts<1||value.leaseStartedAt<value.createdAt||duration<15||duration>300)deny();
    if(value.status==='leased'){if(value.deliveredAt!==null||value.failedAt!==null||value.updatedAt!==value.leaseStartedAt||!noReceipt)deny();}
    else if(value.status==='delivered'){hex(value.deliveryIdempotencyKey);hex(value.receiptRequestId);hex(value.providerRef);epoch(value.acceptedAt);epoch(value.deliveredAt);
      if(value.failedAt!==null||value.deliveredAt!==value.updatedAt||value.acceptedAt!==value.deliveredAt
      ||value.deliveredAt<value.leaseStartedAt||value.deliveredAt>value.leaseExpiresAt)deny();}
    else{epoch(value.failedAt);if(value.deliveredAt!==null||value.failedAt!==value.updatedAt||value.failedAt<=value.leaseExpiresAt
      ||value.attempts!==MAX_ATTEMPTS||!noReceipt)deny();}}
  return value;
}
function request(value){exact(value,['event','envelopeId']);return{event:canonicalEvent(value.event),envelopeId:hex(value.envelopeId)};}
function createPrivilegedFactorRecoveryDeliveryJobStore(config){exact(config,['db','composer','randomBytes','now','leaseSeconds']);const {db,composer,randomBytes,now,leaseSeconds}=config;
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!composer||typeof composer.compose!=='function'
    ||typeof randomBytes!=='function'||typeof now!=='function'||!Number.isSafeInteger(leaseSeconds)||leaseSeconds<15||leaseSeconds>300)deny();
  async function current(req){const set=validatePrivilegedFactorRecoveryDeliveryEnvelopes(await composer.compose(req.event),req.event),matches=
    set.filter(row=>row.envelopeId===req.envelopeId);if(matches.length!==1)deny();return{set,envelope:matches[0]};}
  function refs(event,set,envelope){const jobId=derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId);return{jobId,
    eventRef:db.collection(EVENT_COLLECTION).doc(event.eventId),manifestRef:db.collection(MANIFEST_COLLECTION).doc(event.eventId),
    envelopeRefs:set.map(row=>db.collection(ENVELOPE_COLLECTION).doc(row.envelopeId)),jobRef:db.collection(JOB_COLLECTION).doc(jobId)};}
  async function evidence(tx,pointers,event,set,envelope){const [eventSnap,manifestSnap,...tail]=await Promise.all([
    tx.get(pointers.eventRef),tx.get(pointers.manifestRef),...pointers.envelopeRefs.map(ref=>tx.get(ref)),tx.get(pointers.jobRef)]),jobSnap=tail.pop();
    if(!eventSnap.exists||!manifestSnap.exists||tail.some(snap=>!snap.exists))deny();
    validatePrivilegedFactorRecoverySecurityEvent(eventSnap.data(),eventExpected(event));validateManifest(manifestSnap.data(),manifestExpected(event,set));
    for(let index=0;index<set.length;index++)same(tail[index].data(),set[index]);return jobSnap;}
  async function recover(pointers,event,set,envelope,accept){return db.runTransaction(async tx=>{
    const jobSnap=await evidence(tx,pointers,event,set,envelope);if(!jobSnap.exists)deny();return await accept(validateJob(jobSnap.data(),envelope),tx);});}
  async function delivered(tx,envelope,job){const key=derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope),
    requestId=derivePrivilegedFactorRecoveryRequestId(key,job);if(job.deliveryIdempotencyKey!==key||job.receiptRequestId!==requestId)deny();
    const snap=await tx.get(db.collection(RECEIPT_COLLECTION).doc(requestId));if(!snap.exists)deny();
    const receipt=validatePrivilegedFactorRecoveryAcceptedReceipt(snap.data());if(receipt.deliveryIdempotencyKey!==key
      ||receipt.requestId!==requestId||receipt.attempt!==job.attempts||receipt.providerRef!==job.providerRef
      ||receipt.acceptedAt!==job.acceptedAt)deny();return Object.freeze({status:'DELIVERED'});}
  async function receiptAbsent(tx,envelope,job){if(job.status==='pending')return;const key=derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope),
    requestId=derivePrivilegedFactorRecoveryRequestId(key,job),snap=await tx.get(db.collection(RECEIPT_COLLECTION).doc(requestId));if(snap.exists)deny();}
  return Object.freeze({
    prepare:async(...args)=>{if(args.length!==1)deny();let req,set,envelope,pointers;try{req=request(args[0]);({set,envelope}=await current(req));pointers=refs(req.event,set,envelope);
      try{return await db.runTransaction(async tx=>{const jobSnap=await evidence(tx,pointers,req.event,set,envelope);if(jobSnap.exists){const job=validateJob(jobSnap.data(),envelope);
        if(job.status==='delivered')await delivered(tx,envelope,job);else await receiptAbsent(tx,envelope,job);
        return Object.freeze({status:'EXISTS',jobId:pointers.jobId});}const currentTime=epoch(now());if(currentTime<req.event.createdAt)deny();const job={schemaVersion:JOB_SCHEMA,jobId:pointers.jobId,
        envelopeId:envelope.envelopeId,eventId:envelope.eventId,routeSetId:envelope.routeSetId,routeBindingId:envelope.routeBindingId,
        recipientUid:envelope.recipientUid,audience:envelope.audience,status:'pending',attempts:0,maxAttempts:MAX_ATTEMPTS,
        leaseTokenHash:null,leaseStartedAt:null,leaseExpiresAt:null,createdAt:currentTime,updatedAt:currentTime,deliveredAt:null,failedAt:null,
        deliveryIdempotencyKey:null,receiptRequestId:null,providerRef:null,acceptedAt:null};tx.create(pointers.jobRef,job);
        return Object.freeze({status:'CREATED',jobId:pointers.jobId});});}catch{return await recover(pointers,req.event,set,envelope,async(job,tx)=>{
        if(job.status==='delivered')await delivered(tx,envelope,job);else await receiptAbsent(tx,envelope,job);
        return Object.freeze({status:'EXISTS',jobId:pointers.jobId,recovered:true});});}}catch{deny();}},
    lease:async(...args)=>{if(args.length!==1)deny();let req,set,envelope,pointers,raw,candidateHash;try{req=request(args[0]);({set,envelope}=await current(req));pointers=refs(req.event,set,envelope);
      const bytes=randomBytes(32);if(!(bytes instanceof Uint8Array)||bytes.byteLength!==32)deny();raw=Buffer.from(bytes).toString('base64url');candidateHash=tokenHash(pointers.jobId,envelope.envelopeId,raw);
      try{return await db.runTransaction(async tx=>{const jobSnap=await evidence(tx,pointers,req.event,set,envelope);if(!jobSnap.exists)deny();const job=validateJob(jobSnap.data(),envelope),currentTime=epoch(now());
        if(currentTime<job.updatedAt)deny();if(job.status==='delivered')return await delivered(tx,envelope,job);await receiptAbsent(tx,envelope,job);
        if(job.status==='failed')return Object.freeze({status:'FAILED'});
        if(job.status==='leased'&&currentTime<=job.leaseExpiresAt)return Object.freeze({status:'BUSY',attempt:job.attempts,leaseExpiresAt:job.leaseExpiresAt});
        if(job.attempts>=MAX_ATTEMPTS){tx.update(pointers.jobRef,{status:'failed',updatedAt:currentTime,failedAt:currentTime});return Object.freeze({status:'FAILED'});}
        const attempt=job.attempts+1,leaseExpiresAt=epoch(currentTime+leaseSeconds);tx.update(pointers.jobRef,{status:'leased',attempts:attempt,
          leaseTokenHash:candidateHash,leaseStartedAt:currentTime,leaseExpiresAt,updatedAt:currentTime});return Object.freeze({status:'LEASED',jobId:pointers.jobId,
          attempt,leaseToken:raw,leaseExpiresAt,recovered:false});});}catch{return await recover(pointers,req.event,set,envelope,async(job,tx)=>{if(job.status!=='delivered')await receiptAbsent(tx,envelope,job);
        if(job.status==='leased'&&sameHash(job.leaseTokenHash,candidateHash))return Object.freeze({status:'LEASED',jobId:pointers.jobId,
          attempt:job.attempts,leaseToken:raw,leaseExpiresAt:job.leaseExpiresAt,recovered:true});
        if(job.status==='failed')return Object.freeze({status:'FAILED'});if(job.status==='delivered')return delivered(tx,envelope,job);deny();});}
    }catch{deny();}}
  });
}

module.exports={JOB_COLLECTION,JOB_SCHEMA,MAX_ATTEMPTS,derivePrivilegedFactorRecoveryDeliveryJobId,
  createPrivilegedFactorRecoveryDeliveryJobStore};
