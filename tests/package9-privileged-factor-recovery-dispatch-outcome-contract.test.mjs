import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import crypto from 'node:crypto';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopesApi=require('../functions/privileged-factor-recovery-delivery-envelope'),jobs=require('../functions/privileged-factor-recovery-delivery-job-store'),
  transport=require('../functions/privileged-factor-recovery-transport-contract'),outcomes=require('../functions/privileged-factor-recovery-dispatch-outcome-contract'),
  clone=structuredClone,denied=e=>e?.code==='permission-denied';
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'8'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:3_500_000_000});
function digest(tuple){return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');}
async function setup(){let clock=3_500_000_120;const routeRefs={'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)},profiles={
  target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
  'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users=Object.fromEntries(Object.keys(profiles).map(uid=>
    [uid,{uid,disabled:false,emailVerified:true}])),authority=authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],
    readProfileProjection:async uid=>profiles[uid],readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:routeRefs[recipientUid],status:'active',verified:true,version:1})}),
  composer=envelopesApi.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy}),envelopes=await composer.compose(event),envelope=envelopes[0],
  rawToken=Buffer.alloc(32,7).toString('base64url'),jobId=jobs.derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId),job={schemaVersion:jobs.JOB_SCHEMA,jobId,
    envelopeId:envelope.envelopeId,eventId:envelope.eventId,routeSetId:envelope.routeSetId,routeBindingId:envelope.routeBindingId,recipientUid:envelope.recipientUid,
    audience:envelope.audience,status:'leased',attempts:1,maxAttempts:jobs.MAX_ATTEMPTS,leaseTokenHash:digest([jobs.JOB_SCHEMA,jobId,envelope.envelopeId,rawToken]),
    leaseStartedAt:3_500_000_110,leaseExpiresAt:3_500_000_140,createdAt:3_500_000_100,updatedAt:3_500_000_110,deliveredAt:null,failedAt:null,
    deliveryIdempotencyKey:null,receiptRequestId:null,providerRef:null,acceptedAt:null},base={event,envelopes,envelopeId:envelope.envelopeId,job,leaseToken:rawToken},
  request=transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock}).createRequest(base),current={job,leaseToken:rawToken,request},contract=
  outcomes.createPrivilegedFactorRecoveryDispatchOutcomeContract({now:()=>clock});return{contract,composer,routeRefs,envelopes,envelope,current,setClock:value=>clock=value,getClock:()=>clock};}
function provider(attempt,overrides={}){return{deliveryIdempotencyKey:attempt.request.deliveryIdempotencyKey,requestId:attempt.request.requestId,
  attempt:attempt.request.attempt,status:'accepted',providerRef:'a'.repeat(64),...overrides};}
function accepted(attempt,completion={status:'not-submitted'}){return{kind:'accepted',attempt,providerResult:provider(attempt),completion};}
function input(env,outcome,current=env.current,envelopes=env.envelopes,envelopeId=env.envelope.envelopeId){return{event,envelopes,envelopeId,current,outcome};}
function nextAttempt(env,attempt=2){const value=clone(env.current),token=Buffer.alloc(32,attempt+7).toString('base64url');value.leaseToken=token;value.job.attempts=attempt;
  value.job.leaseStartedAt=3_500_000_140+(attempt-2)*30;value.job.leaseExpiresAt=value.job.leaseStartedAt+30;value.job.updatedAt=value.job.leaseStartedAt;
  value.job.leaseTokenHash=digest([jobs.JOB_SCHEMA,value.job.jobId,value.job.envelopeId,token]);env.setClock(value.job.leaseStartedAt+10);value.request=
    transport.createPrivilegedFactorRecoveryTransportContract({now:env.getClock}).createRequest({event,envelopes:env.envelopes,envelopeId:env.envelope.envelopeId,
      job:value.job,leaseToken:value.leaseToken});return value;}
test('current exact acceptance is eligible for N and exact N completion is only confirmed',async()=>{const env=await setup();assert.deepEqual(env.contract.classify(input(env,accepted(env.current))),
  {disposition:'ACCEPTANCE_ELIGIBLE_FOR_N',automaticRetry:false,markDelivered:false});const committed={status:'committed',result:{status:'CREATED',
    deliveryIdempotencyKey:env.current.request.deliveryIdempotencyKey,requestId:env.current.request.requestId}};
  assert.deepEqual(env.contract.classify(input(env,accepted(env.current,committed))),{disposition:'N_COMPLETION_CONFIRMED',automaticRetry:false,markDelivered:false});});
test('accepted but failed or unknown completion and every post-dispatch ambiguity require reconciliation',async()=>{const env=await setup();for(const status of ['failed','unknown'])
  assert.equal(env.contract.classify(input(env,accepted(env.current,{status}))).disposition,'RECONCILIATION_REQUIRED');for(const reason of
  ['timeout','connection-lost','process-interrupted','malformed-result','unknown'])assert.equal(env.contract.classify(input(env,{kind:'ambiguous',reason})).disposition,'RECONCILIATION_REQUIRED');});
test('proven pre-invocation failure reports no observed acceptance without authorizing retry',async()=>{const env=await setup();for(const reason of ['validation-failed','provider-unavailable'])
  assert.deepEqual(env.contract.classify(input(env,{kind:'not-invoked',reason})),{disposition:'CURRENT_ATTEMPT_NO_ACCEPTANCE_OBSERVED',automaticRetry:false,markDelivered:false});});
test('earlier-attempt acceptance always reconciles and is never rewritten to current attempt',async()=>{const env=await setup(),first=clone(env.current),second=nextAttempt(env);
  const result=env.contract.classify(input(env,accepted(first),second));assert.equal(result.disposition,'RECONCILIATION_REQUIRED');assert.equal(first.request.attempt,1);
  assert.equal(second.request.attempt,2);assert.equal(first.request.deliveryIdempotencyKey,second.request.deliveryIdempotencyKey);assert.notEqual(first.request.requestId,second.request.requestId);});
test('mismatched keys changed token or window deny',async()=>{for(const mode of ['key','request','token','window']){const env=await setup(),value=input(env,accepted(env.current));
  if(mode==='key')value.outcome.providerResult.deliveryIdempotencyKey='f'.repeat(64);if(mode==='request')value.outcome.providerResult.requestId='f'.repeat(64);
  if(mode==='token')value.current.leaseToken=Buffer.alloc(32,9).toString('base64url');if(mode==='window')value.current.job.leaseExpiresAt++;assert.throws(()=>env.contract.classify(value),denied);}});
test('late and takeover observations preserve uncertainty while exact lease expiry remains eligible',async()=>{const env=await setup();env.setClock(env.current.job.leaseExpiresAt);
  assert.equal(env.contract.classify(input(env,accepted(env.current))).disposition,'ACCEPTANCE_ELIGIBLE_FOR_N');env.setClock(env.current.job.leaseExpiresAt+1);
  assert.equal(env.contract.classify(input(env,{kind:'ambiguous',reason:'timeout'})).disposition,'RECONCILIATION_REQUIRED');
  assert.equal(env.contract.classify(input(env,accepted(env.current,{status:'unknown'}))).disposition,'RECONCILIATION_REQUIRED');
  assert.equal(env.contract.classify(input(env,accepted(env.current,{status:'failed'}))).disposition,'RECONCILIATION_REQUIRED');
  assert.equal(env.contract.classify(input(env,accepted(env.current))).disposition,'RECONCILIATION_REQUIRED');const first=clone(env.current),second=nextAttempt(env);
  assert.equal(env.contract.classify(input(env,accepted(first),second)).disposition,'RECONCILIATION_REQUIRED');});
test('exhaustion is conservatively unresolved without complete exact all-attempt history',async()=>{let env=await setup(),third=nextAttempt(env,3);assert.deepEqual(env.contract.classify(input(env,
  {kind:'exhausted',evidence:'acceptance-unresolved'},third)),{disposition:'EXHAUSTED_RECONCILIATION_REQUIRED',automaticRetry:false,markDelivered:false});
  env=await setup();third=nextAttempt(env,3);assert.throws(()=>env.contract.classify(input(env,{kind:'exhausted',evidence:'all-proven-not-invoked'},third)),denied);
  assert.equal(env.contract.classify(input(env,{kind:'ambiguous',reason:'unknown'},third)).disposition,'RECONCILIATION_REQUIRED');env=await setup();assert.throws(()=>env.contract.classify(input(env,
    {kind:'exhausted',evidence:'acceptance-unresolved'})),denied);});
test('interleaved worker outcomes preserve one delivery key separate attempt IDs and uncertainty',async()=>{const env=await setup(),first=clone(env.current),second=nextAttempt(env);
  assert.equal(env.contract.classify(input(env,{kind:'ambiguous',reason:'connection-lost'},second)).disposition,'RECONCILIATION_REQUIRED');
  assert.equal(env.contract.classify(input(env,accepted(first),second)).disposition,'RECONCILIATION_REQUIRED');assert.equal(first.request.deliveryIdempotencyKey,second.request.deliveryIdempotencyKey);
  assert.notEqual(first.request.requestId,second.request.requestId);});
test('changed authority-derived route set is changed input and cannot validate an old request',async()=>{const env=await setup();env.routeRefs['admin-a']='4'.repeat(64);const changed=await env.composer.compose(event);
  assert.throws(()=>env.contract.classify(input(env,{kind:'ambiguous',reason:'unknown'},env.current,changed)),denied);});
test('strict outcome schemas reject arbitrary provider data client time and malformed completion',async()=>{const env=await setup();for(const mutate of [x=>{x.outcome.error='private'},
  x=>{x.outcome.observedAt=env.getClock()},x=>{x.outcome.providerResult.rawResponse='private'},x=>{x.outcome.completion.result={status:'CREATED',
    deliveryIdempotencyKey:'f'.repeat(64),requestId:env.current.request.requestId}},x=>{x.extra=true}]){const value=input(env,accepted(env.current));mutate(value);
  assert.throws(()=>env.contract.classify(value),denied);}});
test('contract is pure unwired and has no persistence provider network retry timer or logging surface',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-dispatch-outcome-contract.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-dispatch-outcome-contract/);assert.doesNotMatch(source,/\.where\(|\.list|\.(?:create|set|update|delete)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|setInterval|setTimeout|send\(|deliver\(/i);});
