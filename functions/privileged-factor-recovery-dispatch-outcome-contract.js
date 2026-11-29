'use strict';

const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
const {validatePrivilegedFactorRecoveryDeliveryEnvelopes}=require('./privileged-factor-recovery-delivery-envelope');
const {createPrivilegedFactorRecoveryTransportContract}=require('./privileged-factor-recovery-transport-contract');
const {MAX_ATTEMPTS}=require('./privileged-factor-recovery-transport-identity');
function deny(){const e=new Error('Privileged factor recovery dispatch outcome denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))deny();return v;}
function epoch(v){if(!Number.isSafeInteger(v)||v<1)deny();return v;}
function same(left,right){exact(left,Object.keys(right));for(const key of Object.keys(right))if(left[key]!==right[key])deny();return left;}
function canonicalEvent(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);}
const fixed=disposition=>Object.freeze({disposition,automaticRetry:false,markDelivered:false});
const ELIGIBLE=fixed('ACCEPTANCE_ELIGIBLE_FOR_N'),CONFIRMED=fixed('N_COMPLETION_CONFIRMED'),RECONCILE=fixed('RECONCILIATION_REQUIRED'),
  NONE=fixed('CURRENT_ATTEMPT_NO_ACCEPTANCE_OBSERVED'),EXHAUSTED_UNKNOWN=fixed('EXHAUSTED_RECONCILIATION_REQUIRED');
function createPrivilegedFactorRecoveryDispatchOutcomeContract(config,...extra){if(extra.length)deny();exact(config,['now']);const {now}=config;if(typeof now!=='function')deny();
  function attempt(value,event,envelopes,envelopeId,clock){exact(value,['job','leaseToken','request']);const contract=createPrivilegedFactorRecoveryTransportContract({now:clock}),
    expected=contract.createRequest({event,envelopes,envelopeId,job:value.job,leaseToken:value.leaseToken});same(value.request,expected);return value;}
  function provider(value,request){exact(value,['deliveryIdempotencyKey','requestId','attempt','status','providerRef']);if(value.deliveryIdempotencyKey!==request.deliveryIdempotencyKey
    ||value.requestId!==request.requestId||value.attempt!==request.attempt||value.status!=='accepted')deny();hex(value.providerRef);return value;}
  function completion(value,request){if(value.status==='not-submitted'||value.status==='failed'||value.status==='unknown'){exact(value,['status']);return value.status;}
    exact(value,['status','result']);if(value.status!=='committed')deny();exact(value.result,['status','deliveryIdempotencyKey','requestId']);
    if(!['CREATED','EXISTS'].includes(value.result.status)||value.result.deliveryIdempotencyKey!==request.deliveryIdempotencyKey
      ||value.result.requestId!==request.requestId)deny();return 'committed';}
  return Object.freeze({classify:(...args)=>{if(args.length!==1)deny();try{exact(args[0],['event','envelopes','envelopeId','current','outcome']);const event=canonicalEvent(args[0].event),
      envelopes=validatePrivilegedFactorRecoveryDeliveryEnvelopes(args[0].envelopes,event),envelopeId=hex(args[0].envelopeId),observedAt=epoch(now()),current=
      attempt(args[0].current,event,envelopes,envelopeId,()=>args[0].current.job.leaseStartedAt),outcome=args[0].outcome;
      if(observedAt<current.job.leaseStartedAt)deny();if(outcome.kind==='ambiguous'){exact(outcome,['kind','reason']);
        if(!['timeout','connection-lost','process-interrupted','malformed-result','unknown'].includes(outcome.reason))deny();return RECONCILE;}
      if(outcome.kind==='not-invoked'){exact(outcome,['kind','reason']);if(!['validation-failed','provider-unavailable'].includes(outcome.reason))deny();return NONE;}
      if(outcome.kind==='exhausted'){exact(outcome,['kind','evidence']);if(current.job.attempts!==MAX_ATTEMPTS||outcome.evidence!=='acceptance-unresolved')deny();return EXHAUSTED_UNKNOWN;}
      exact(outcome,['kind','attempt','providerResult','completion']);if(outcome.kind!=='accepted')deny();const observed=
        attempt(outcome.attempt,event,envelopes,envelopeId,()=>outcome.attempt.job.leaseStartedAt);provider(outcome.providerResult,observed.request);
      if(observed.request.deliveryIdempotencyKey!==current.request.deliveryIdempotencyKey)deny();const completed=completion(outcome.completion,observed.request);
      if(observed.request.requestId===current.request.requestId){same(observed.request,current.request);if(completed==='committed')return CONFIRMED;
        if(completed!=='not-submitted'||observedAt>current.job.leaseExpiresAt)return RECONCILE;createPrivilegedFactorRecoveryTransportContract({now:()=>observedAt}).acceptReceipt({event,envelopes,
          envelopeId,job:current.job,leaseToken:current.leaseToken,request:current.request,providerResult:outcome.providerResult});return ELIGIBLE;}
      if(observed.job.attempts>=current.job.attempts||observed.request.attempt>=current.request.attempt)deny();return RECONCILE;
    }catch{deny();}}});
}

module.exports={createPrivilegedFactorRecoveryDispatchOutcomeContract};
