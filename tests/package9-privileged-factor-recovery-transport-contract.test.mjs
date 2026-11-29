import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import crypto from 'node:crypto';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopesApi=require('../functions/privileged-factor-recovery-delivery-envelope'),jobs=require('../functions/privileged-factor-recovery-delivery-job-store'),
  transport=require('../functions/privileged-factor-recovery-transport-contract'),denied=e=>e?.code==='permission-denied',clone=structuredClone;
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'c'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:3_200_000_000}),rawToken=Buffer.alloc(32,7).toString('base64url');
function digest(tuple){return crypto.createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex');}
async function setup(){let clock=3_200_000_120;const profiles={target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
  'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users=Object.fromEntries(Object.keys(profiles).map(uid=>
    [uid,{uid,disabled:false,emailVerified:true}])),authority=authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],
    readProfileProjection:async uid=>profiles[uid],readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:{'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)}[recipientUid],status:'active',verified:true,version:1})}),
    composer=envelopesApi.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy}),envelopes=await composer.compose(event),envelope=envelopes[0],
    jobId=jobs.derivePrivilegedFactorRecoveryDeliveryJobId(envelope.envelopeId),job={schemaVersion:jobs.JOB_SCHEMA,jobId,envelopeId:envelope.envelopeId,
      eventId:envelope.eventId,routeSetId:envelope.routeSetId,routeBindingId:envelope.routeBindingId,recipientUid:envelope.recipientUid,audience:envelope.audience,
      status:'leased',attempts:1,maxAttempts:jobs.MAX_ATTEMPTS,leaseTokenHash:digest([jobs.JOB_SCHEMA,jobId,envelope.envelopeId,rawToken]),
      leaseStartedAt:3_200_000_110,leaseExpiresAt:3_200_000_140,createdAt:3_200_000_100,updatedAt:3_200_000_110,deliveredAt:null,failedAt:null,
      deliveryIdempotencyKey:null,receiptRequestId:null,providerRef:null,acceptedAt:null},
    contract=transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock}),input={event,envelopes,envelopeId:envelope.envelopeId,job,leaseToken:rawToken};
  return{contract,input,envelope,job,setClock:value=>clock=value};}
test('stable delivery key and attempt request ID bind the exact envelope route job and lease',async()=>{const env=await setup(),first=env.contract.createRequest(env.input),second=env.contract.createRequest(env.input);
  assert.deepEqual(first,second);assert.deepEqual(Object.keys(first).sort(),['attempt','body','deliveryIdempotencyKey','leaseExpiresAt','requestId','routeKind','routeRef','schemaVersion','templateId','title'].sort());
  assert.equal(first.schemaVersion,transport.REQUEST_SCHEMA);assert.equal(first.attempt,1);assert.equal(first.routeRef,env.envelope.routeRef);assert.match(first.requestId,/^[a-f0-9]{64}$/);
  for(const forbidden of ['eventId','eventType','operationId','recipientUid','audience','jobId','envelopeId','routeSetId','routeBindingId','leaseToken','leaseTokenHash'])
    assert.equal(Object.hasOwn(first,forbidden),false);const next=clone(env.input);next.job.attempts=2;next.job.leaseStartedAt++;next.job.leaseExpiresAt++;
  next.job.updatedAt++;const nextRequest=env.contract.createRequest(next);assert.equal(nextRequest.deliveryIdempotencyKey,first.deliveryIdempotencyKey);
  assert.notEqual(nextRequest.requestId,first.requestId);const other=clone(env.input),otherToken=Buffer.alloc(32,8).toString('base64url');
  other.leaseToken=otherToken;other.job.leaseTokenHash=digest([jobs.JOB_SCHEMA,other.job.jobId,other.job.envelopeId,otherToken]);
  const otherRequest=env.contract.createRequest(other);assert.equal(otherRequest.deliveryIdempotencyKey,first.deliveryIdempotencyKey);
  assert.notEqual(otherRequest.requestId,first.requestId);const sibling=clone(env.input),siblingEnvelope=sibling.envelopes[1];sibling.envelopeId=siblingEnvelope.envelopeId;
  sibling.job.jobId=jobs.derivePrivilegedFactorRecoveryDeliveryJobId(siblingEnvelope.envelopeId);for(const key of ['envelopeId','eventId','routeSetId','routeBindingId','recipientUid','audience'])
    sibling.job[key]=siblingEnvelope[key];sibling.job.leaseTokenHash=digest([jobs.JOB_SCHEMA,sibling.job.jobId,sibling.job.envelopeId,rawToken]);
  assert.notEqual(env.contract.createRequest(sibling).deliveryIdempotencyKey,first.deliveryIdempotencyKey);const serialized=JSON.stringify(first);
  for(const secret of [event.eventId,event.operationId,event.subjectUid,env.envelope.recipientUid,env.job.jobId,env.job.envelopeId,rawToken,env.job.leaseTokenHash])
    assert.equal(serialized.includes(secret),false);});
test('request rejects every cross-binding and exact-shape mutation',async()=>{const env=await setup(),cases=[
  x=>{x.envelopeId='f'.repeat(64)},x=>{x.job.jobId='f'.repeat(64)},x=>{x.job.envelopeId='f'.repeat(64)},x=>{x.job.eventId='f'.repeat(64)},
  x=>{x.job.routeSetId='f'.repeat(64)},x=>{x.job.routeBindingId='f'.repeat(64)},x=>{x.job.recipientUid='other'},
  x=>{x.job.audience=x.job.audience==='subject'?'security':'subject'},x=>{x.job.status='pending'},
  x=>{x.leaseToken=Buffer.alloc(32,8).toString('base64url')},x=>{x.extra=true}];
  for(const mutate of cases){const value=clone(env.input);mutate(value);assert.throws(()=>env.contract.createRequest(value),denied);}});
test('full envelope validation rejects content route event and set mutations',async()=>{const env=await setup();for(const mutate of [
  x=>{x.event.createdAt++},x=>{x.envelopes[0].title='Changed'},x=>{x.envelopes[0].routeRef='f'.repeat(64)},
  x=>{x.envelopes[0].routeSetId='f'.repeat(64)},x=>{x.envelopes.pop()},x=>{x.envelopes.reverse()}]){const value=clone(env.input);mutate(value);
  assert.throws(()=>env.contract.createRequest(value),denied);}});
test('request requires an exact active bounded leased projection',async()=>{const env=await setup();for(const mutate of [
  x=>{x.job.leaseStartedAt=x.job.createdAt-1},x=>{x.job.updatedAt++},x=>{x.job.leaseExpiresAt=x.job.leaseStartedAt+14},
  x=>{x.job.leaseExpiresAt=x.job.leaseStartedAt+301},x=>{x.job.deliveredAt=x.job.updatedAt},x=>{x.job.failedAt=x.job.updatedAt},x=>{x.job.extra=true}]){
  const value=clone(env.input);mutate(value);assert.throws(()=>env.contract.createRequest(value),denied);}env.setClock(env.job.leaseStartedAt-1);
  assert.throws(()=>env.contract.createRequest(env.input),denied);env.setClock(env.job.leaseExpiresAt+1);assert.throws(()=>env.contract.createRequest(env.input),denied);});
test('accepted receipt is exact request attempt provider reference and server time',async()=>{const env=await setup(),request=env.contract.createRequest(env.input),providerResult={requestId:request.requestId,
  deliveryIdempotencyKey:request.deliveryIdempotencyKey,attempt:request.attempt,status:'accepted',providerRef:'a'.repeat(64)},receipt=
  env.contract.acceptReceipt({...env.input,request,providerResult});assert.deepEqual(receipt,{schemaVersion:transport.RECEIPT_SCHEMA,
    deliveryIdempotencyKey:request.deliveryIdempotencyKey,requestId:request.requestId,attempt:1,status:'accepted',providerRef:'a'.repeat(64),acceptedAt:3_200_000_120});
  assert.equal(Object.hasOwn(receipt,'eventId'),false);assert.equal(Object.hasOwn(receipt,'recipientUid'),false);env.setClock(env.job.leaseStartedAt);
  assert.equal(env.contract.acceptReceipt({...env.input,request,providerResult}).acceptedAt,env.job.leaseStartedAt);env.setClock(env.job.leaseExpiresAt);
  assert.equal(env.contract.acceptReceipt({...env.input,request,providerResult}).acceptedAt,env.job.leaseExpiresAt);});
test('receipt rejects queued partial unknown errors extras and client-selected time',async()=>{const env=await setup(),request=env.contract.createRequest(env.input),base={requestId:request.requestId,
  deliveryIdempotencyKey:request.deliveryIdempotencyKey,attempt:request.attempt,status:'accepted',providerRef:'a'.repeat(64)};for(const mutate of [
  x=>{x.status='queued'},x=>{x.status='partial'},x=>{x.status='unknown'},x=>{x.deliveryIdempotencyKey='f'.repeat(64)},
  x=>{x.requestId='f'.repeat(64)},x=>{x.attempt=2},x=>{x.providerRef='not-opaque'},x=>{x.error='private provider error'},x=>{x.acceptedAt=3_200_000_120}]){
  const providerResult=clone(base);mutate(providerResult);assert.throws(()=>env.contract.acceptReceipt({...env.input,request,providerResult}),denied);}});
test('receipt rejects request mutation and server observations outside the active lease',async()=>{const env=await setup(),request=env.contract.createRequest(env.input),providerResult={requestId:request.requestId,
  deliveryIdempotencyKey:request.deliveryIdempotencyKey,attempt:1,status:'accepted',providerRef:'a'.repeat(64)};for(const mutate of [
  x=>{x.deliveryIdempotencyKey='f'.repeat(64)},x=>{x.title='Changed'},x=>{x.routeRef='f'.repeat(64)},x=>{x.attempt=2},x=>{x.extra=true}]){
  const changed=clone(request);mutate(changed);assert.throws(()=>env.contract.acceptReceipt({...env.input,request:changed,providerResult}),denied);}
  env.setClock(env.job.leaseExpiresAt+1);assert.throws(()=>env.contract.acceptReceipt({...env.input,request,providerResult}),denied);});
test('lost first acceptance and a later lease retain one provider deduplication key',async()=>{const env=await setup(),first=env.contract.createRequest(env.input),firstResult={
  deliveryIdempotencyKey:first.deliveryIdempotencyKey,requestId:first.requestId,attempt:1,status:'accepted',providerRef:'a'.repeat(64)},
  firstReceipt=env.contract.acceptReceipt({...env.input,request:first,providerResult:firstResult}),second=clone(env.input),secondToken=Buffer.alloc(32,9).toString('base64url');
  second.leaseToken=secondToken;second.job.attempts=2;second.job.leaseStartedAt=3_200_000_150;second.job.leaseExpiresAt=3_200_000_180;
  second.job.updatedAt=second.job.leaseStartedAt;second.job.leaseTokenHash=digest([jobs.JOB_SCHEMA,second.job.jobId,second.job.envelopeId,secondToken]);
  env.setClock(3_200_000_160);const retry=env.contract.createRequest(second);assert.equal(retry.deliveryIdempotencyKey,first.deliveryIdempotencyKey);
  assert.notEqual(retry.requestId,first.requestId);assert.equal(firstReceipt.deliveryIdempotencyKey,retry.deliveryIdempotencyKey);
  assert.throws(()=>env.contract.acceptReceipt({...second,request:retry,providerResult:firstResult}),denied);const retryResult={...firstResult,requestId:retry.requestId,attempt:2},
    retryReceipt=env.contract.acceptReceipt({...second,request:retry,providerResult:retryResult});assert.equal(retryReceipt.deliveryIdempotencyKey,first.deliveryIdempotencyKey);});
test('transport contract is pure local unwired and exposes no sensitive provider surface',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-transport-contract.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-transport-contract/);assert.doesNotMatch(source,/email|phone|address|credential|proofId|recoveryCode|pepper|factorUid|metadata/i);
  assert.doesNotMatch(source,/\.where\(|\.list|(?:tx|db|ref)\.(?:create|set|update|delete)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|setInterval|setTimeout|send\(/i);});
test('constructor and APIs are exact and isolate the server clock dependency',async()=>{let clock=3_200_000_120;const config={now:()=>clock},contract=
  transport.createPrivilegedFactorRecoveryTransportContract(config),env=await setup();config.now=()=>0;assert.equal(contract.createRequest(env.input).attempt,1);
  assert.throws(()=>transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock},true),denied);
  assert.throws(()=>transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock,extra:true}),denied);
  assert.throws(()=>contract.createRequest(env.input,true),denied);assert.throws(()=>contract.acceptReceipt(env.input,true),denied);});
