'use strict';

const crypto=require('node:crypto');
const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const {JOB_SCHEMA,REQUEST_SCHEMA,MAX_ATTEMPTS,derivePrivilegedFactorRecoveryDeliveryJobId,derivePrivilegedFactorRecoveryDeliveryIdempotencyKey,
  derivePrivilegedFactorRecoveryRequestId}=require('./privileged-factor-recovery-transport-identity');
const {RECEIPT_SCHEMA}=require('./privileged-factor-recovery-accepted-receipt-evidence');
function deny(){const e=new Error('Privileged factor recovery transport contract denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function token(v){if(typeof v!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(v))deny();return v;}
function hash(tuple){return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');}
function sameHash(left,right){return crypto.timingSafeEqual(Buffer.from(hex(left),'hex'),Buffer.from(hex(right),'hex'));}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);}
function leaseTokenHash(jobId,envelopeId,value){return hash([JOB_SCHEMA,jobId,envelopeId,token(value)]);}
function leasedJob(value,envelope,rawToken){exact(value,['schemaVersion','jobId','envelopeId','eventId','routeSetId','routeBindingId','recipientUid','audience',
  'status','attempts','maxAttempts','leaseTokenHash','leaseStartedAt','leaseExpiresAt','createdAt','updatedAt','deliveredAt','failedAt',
  'deliveryIdempotencyKey','receiptRequestId','providerRef','acceptedAt']);
  if(value.schemaVersion!==JOB_SCHEMA||value.jobId!==derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId)
    ||value.envelopeId!==envelope.envelopeId||value.eventId!==envelope.eventId||value.routeSetId!==envelope.routeSetId
    ||value.routeBindingId!==envelope.routeBindingId||value.recipientUid!==envelope.recipientUid||value.audience!==envelope.audience
    ||value.status!=='leased'||!Number.isSafeInteger(value.attempts)||value.attempts<1||value.attempts>MAX_ATTEMPTS
    ||value.maxAttempts!==MAX_ATTEMPTS||value.deliveredAt!==null||value.failedAt!==null||value.deliveryIdempotencyKey!==null
    ||value.receiptRequestId!==null||value.providerRef!==null||value.acceptedAt!==null)deny();
  epoch(value.createdAt);epoch(value.updatedAt);epoch(value.leaseStartedAt);epoch(value.leaseExpiresAt);
  const duration=value.leaseExpiresAt-value.leaseStartedAt;if(value.createdAt<envelope.createdAt||value.leaseStartedAt<value.createdAt
    ||value.updatedAt!==value.leaseStartedAt||duration<15||duration>300
    ||!sameHash(value.leaseTokenHash,leaseTokenHash(value.jobId,envelope.envelopeId,rawToken)))deny();return value;}
function requestValue(envelope,job){const key=derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(envelope);return Object.freeze({schemaVersion:REQUEST_SCHEMA,
  deliveryIdempotencyKey:key,requestId:derivePrivilegedFactorRecoveryRequestId(key,job),
  routeKind:envelope.routeKind,routeRef:envelope.routeRef,templateId:envelope.templateId,title:envelope.title,body:envelope.body,
  attempt:job.attempts,leaseExpiresAt:job.leaseExpiresAt});}
function validateRequest(value,expected){exact(value,['schemaVersion','deliveryIdempotencyKey','requestId','routeKind','routeRef','templateId','title','body','attempt','leaseExpiresAt']);
  for(const key of Object.keys(expected))if(value[key]!==expected[key])deny();return value;}
function context(value,observedAt){exact(value,['event','envelopes','envelopeId','job','leaseToken']);const event=canonicalEvent(value.event),
  envelopes=validatePrivilegedFactorRecoveryDeliveryEnvelopes(value.envelopes,event),matches=envelopes.filter(row=>row.envelopeId===hex(value.envelopeId));
  if(matches.length!==1)deny();const envelope=matches[0],job=leasedJob(value.job,envelope,value.leaseToken);epoch(observedAt);
  if(observedAt<job.leaseStartedAt||observedAt>job.leaseExpiresAt)deny();return{event,envelope,job,request:requestValue(envelope,job)};}
function createPrivilegedFactorRecoveryTransportContract(config,...extra){if(extra.length)deny();exact(config,['now']);const {now}=config;if(typeof now!=='function')deny();
  return Object.freeze({
    createRequest:(...args)=>{if(args.length!==1)deny();try{return context(args[0],now()).request;}catch{deny();}},
    acceptReceipt:(...args)=>{if(args.length!==1)deny();try{exact(args[0],['event','envelopes','envelopeId','job','leaseToken','request','providerResult']);
      const observedAt=epoch(now()),base={event:args[0].event,envelopes:args[0].envelopes,envelopeId:args[0].envelopeId,
        job:args[0].job,leaseToken:args[0].leaseToken},resolved=context(base,observedAt),request=validateRequest(args[0].request,resolved.request),
        provider=exact(args[0].providerResult,['deliveryIdempotencyKey','requestId','attempt','status','providerRef']);
      if(provider.deliveryIdempotencyKey!==request.deliveryIdempotencyKey||provider.requestId!==request.requestId
        ||provider.attempt!==request.attempt||provider.status!=='accepted')deny();hex(provider.providerRef);
      return Object.freeze({schemaVersion:RECEIPT_SCHEMA,deliveryIdempotencyKey:request.deliveryIdempotencyKey,requestId:request.requestId,
        attempt:request.attempt,status:'accepted',providerRef:provider.providerRef,acceptedAt:observedAt});}catch{deny();}}
  });
}

module.exports={REQUEST_SCHEMA,RECEIPT_SCHEMA,createPrivilegedFactorRecoveryTransportContract};
