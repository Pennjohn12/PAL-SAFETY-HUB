'use strict';

const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const {EVENT_COLLECTION,ENVELOPE_COLLECTION,MANIFEST_COLLECTION,MANIFEST_SCHEMA}=
  require('./privileged-factor-recovery-pending-envelope-store');
const {JOB_COLLECTION}=require('./privileged-factor-recovery-delivery-job-store');
const {createPrivilegedFactorRecoveryTransportContract}=require('./privileged-factor-recovery-transport-contract');
const {RECEIPT_COLLECTION,validatePrivilegedFactorRecoveryAcceptedReceipt}=
  require('./privileged-factor-recovery-accepted-receipt-evidence');
function deny(){const e=new Error('Privileged factor recovery accepted receipt persistence denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function same(left,right){const keys=Object.keys(right);exact(left,keys);for(const key of keys)if(left[key]!==right[key])deny();return left;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);}
function eventExpected(event){return event.eventType==='ROTATION_COMPLETED'
  ?{eventType:event.eventType,subjectUid:event.subjectUid,generation:event.generation,createdAt:event.createdAt}
  :{eventType:event.eventType,operationId:event.operationId,subjectUid:event.subjectUid,action:event.action,createdAt:event.createdAt};}
function manifestExpected(event,set){return{schemaVersion:MANIFEST_SCHEMA,eventId:event.eventId,routeSetId:set[0].routeSetId,
  envelopeCount:set.length,envelopeIds:set.map(row=>row.envelopeId)};}
function validateManifest(value,expected){exact(value,['schemaVersion','eventId','routeSetId','envelopeCount','envelopeIds']);
  if(value.schemaVersion!==expected.schemaVersion||value.eventId!==expected.eventId||value.routeSetId!==expected.routeSetId
    ||value.envelopeCount!==expected.envelopeCount||!Array.isArray(value.envelopeIds)||value.envelopeIds.length!==expected.envelopeIds.length)deny();
  for(let index=0;index<expected.envelopeIds.length;index++)if(value.envelopeIds[index]!==expected.envelopeIds[index])deny();return value;}
function input(value){exact(value,['event','envelopeId','job','leaseToken','request','providerResult']);return{...value,event:canonicalEvent(value.event),envelopeId:hex(value.envelopeId)};}
function createPrivilegedFactorRecoveryAcceptedReceiptStore(config,...extra){if(extra.length)deny();exact(config,['db','composer','now']);const {db,composer,now}=config;
  if(!db||typeof db.collection!=='function'||typeof db.runTransaction!=='function'||!composer||typeof composer.compose!=='function'||typeof now!=='function')deny();
  async function resolve(value){const req=input(value),set=validatePrivilegedFactorRecoveryDeliveryEnvelopes(await composer.compose(req.event),req.event),matches=
    set.filter(row=>row.envelopeId===req.envelopeId);if(matches.length!==1)deny();const envelope=matches[0],requestContract=
    createPrivilegedFactorRecoveryTransportContract({now:()=>req.job.leaseStartedAt}),expectedRequest=requestContract.createRequest({event:req.event,
      envelopes:set,envelopeId:req.envelopeId,job:req.job,leaseToken:req.leaseToken});same(req.request,expectedRequest);return{req,set,envelope};}
  function refs(event,set,job,request){return{eventRef:db.collection(EVENT_COLLECTION).doc(event.eventId),
    manifestRef:db.collection(MANIFEST_COLLECTION).doc(event.eventId),envelopeRefs:set.map(row=>db.collection(ENVELOPE_COLLECTION).doc(row.envelopeId)),
    jobRef:db.collection(JOB_COLLECTION).doc(job.jobId),receiptRef:db.collection(RECEIPT_COLLECTION).doc(request.requestId)};}
  async function evidence(tx,pointers,event,set){const [eventSnap,manifestSnap,...tail]=await Promise.all([tx.get(pointers.eventRef),tx.get(pointers.manifestRef),
    ...pointers.envelopeRefs.map(ref=>tx.get(ref)),tx.get(pointers.jobRef),tx.get(pointers.receiptRef)]),receiptSnap=tail.pop(),jobSnap=tail.pop();
    if(!eventSnap.exists||!manifestSnap.exists||tail.some(snap=>!snap.exists)||!jobSnap.exists)deny();
    validatePrivilegedFactorRecoverySecurityEvent(eventSnap.data(),eventExpected(event));validateManifest(manifestSnap.data(),manifestExpected(event,set));
    for(let index=0;index<set.length;index++)same(tail[index].data(),set[index]);return{jobSnap,receiptSnap};}
  function acceptedAt(value,set,envelope){exact(value.receipt,['schemaVersion','deliveryIdempotencyKey','requestId','attempt','status','providerRef','acceptedAt']);
    validatePrivilegedFactorRecoveryAcceptedReceipt(value.receipt);
    const expected=createPrivilegedFactorRecoveryTransportContract({now:()=>epoch(value.receipt.acceptedAt)}).acceptReceipt({event:value.req.event,
      envelopes:set,envelopeId:envelope.envelopeId,job:value.req.job,leaseToken:value.req.leaseToken,request:value.req.request,
      providerResult:value.req.providerResult});return same(value.receipt,expected);}
  function deliveredJob(job,receipt){return{...job,status:'delivered',updatedAt:receipt.acceptedAt,deliveredAt:receipt.acceptedAt,
    deliveryIdempotencyKey:receipt.deliveryIdempotencyKey,receiptRequestId:receipt.requestId,providerRef:receipt.providerRef,acceptedAt:receipt.acceptedAt};}
  async function replay(tx,pointers,resolved){const current=await evidence(tx,pointers,resolved.req.event,resolved.set);if(!current.receiptSnap.exists)deny();
    const receipt=acceptedAt({req:resolved.req,receipt:current.receiptSnap.data()},resolved.set,resolved.envelope);
    same(current.jobSnap.data(),deliveredJob(resolved.req.job,receipt));return Object.freeze({status:'EXISTS',
      deliveryIdempotencyKey:receipt.deliveryIdempotencyKey,requestId:receipt.requestId});}
  return Object.freeze({complete:async(...args)=>{if(args.length!==1)deny();let resolved,pointers;try{resolved=await resolve(args[0]);pointers=
      refs(resolved.req.event,resolved.set,resolved.req.job,resolved.req.request);try{return await db.runTransaction(async tx=>{
        const current=await evidence(tx,pointers,resolved.req.event,resolved.set);if(current.receiptSnap.exists){const receipt=acceptedAt({req:resolved.req,
          receipt:current.receiptSnap.data()},resolved.set,resolved.envelope);same(current.jobSnap.data(),deliveredJob(resolved.req.job,receipt));return Object.freeze({status:'EXISTS',
          deliveryIdempotencyKey:receipt.deliveryIdempotencyKey,requestId:receipt.requestId});}same(current.jobSnap.data(),resolved.req.job);const currentTime=epoch(now()),
          receipt=createPrivilegedFactorRecoveryTransportContract({now:()=>currentTime}).acceptReceipt({event:resolved.req.event,envelopes:resolved.set,
            envelopeId:resolved.envelope.envelopeId,job:resolved.req.job,leaseToken:resolved.req.leaseToken,request:resolved.req.request,
            providerResult:resolved.req.providerResult});tx.create(pointers.receiptRef,receipt);tx.update(pointers.jobRef,{status:'delivered',
            updatedAt:receipt.acceptedAt,deliveredAt:receipt.acceptedAt,deliveryIdempotencyKey:receipt.deliveryIdempotencyKey,
            receiptRequestId:receipt.requestId,providerRef:receipt.providerRef,acceptedAt:receipt.acceptedAt});return Object.freeze({status:'CREATED',
            deliveryIdempotencyKey:receipt.deliveryIdempotencyKey,requestId:receipt.requestId});});}catch{return await db.runTransaction(tx=>replay(tx,pointers,resolved));}
      }catch{deny();}}});
}

module.exports={RECEIPT_COLLECTION,createPrivilegedFactorRecoveryAcceptedReceiptStore};
