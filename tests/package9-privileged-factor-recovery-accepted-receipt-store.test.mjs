import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopesApi=require('../functions/privileged-factor-recovery-delivery-envelope'),pending=require('../functions/privileged-factor-recovery-pending-envelope-store'),
  jobs=require('../functions/privileged-factor-recovery-delivery-job-store'),transport=require('../functions/privileged-factor-recovery-transport-contract'),
  receipts=require('../functions/privileged-factor-recovery-accepted-receipt-store'),clone=v=>v===undefined?undefined:structuredClone(v),denied=e=>e?.code==='permission-denied';
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'d'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:3_300_000_000}),eventPath=`${pending.EVENT_COLLECTION}/${event.eventId}`;
class FakeDb{constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([key,value])=>[key,clone(value)]));this.queue=Promise.resolve();
    this.writeCalls=0;this.failWriteAt=0;this.throwAfterCommit=false;}
  collection(name){return{doc:id=>({path:`${name}/${id}`})};}
  async runTransaction(callback){const run=this.queue.then(async()=>{const work=new Map([...this.rows].map(([key,value])=>[key,clone(value)]));let writes=0;
    const write=(ref,value,merge)=>{writes++;this.writeCalls++;if(this.failWriteAt===writes)throw new Error('fault');if(!merge&&work.has(ref.path))throw new Error('collision');
      if(merge&&!work.has(ref.path))throw new Error('missing');work.set(ref.path,merge?{...work.get(ref.path),...clone(value)}:clone(value));},tx={
      get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),create:(ref,value)=>write(ref,value,false),update:(ref,value)=>write(ref,value,true)};
    const result=await callback(tx);this.rows=work;if(this.throwAfterCommit){this.throwAfterCommit=false;throw new Error('ambiguous');}return result;});
    this.queue=run.catch(()=>{});return run;}}
async function setup(){let clock=3_300_000_100,random=1;const controls={routeRefs:{'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)},
  profiles:{target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
    'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
    'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}}},users=
  Object.fromEntries(Object.keys(controls.profiles).map(uid=>[uid,{uid,disabled:false,emailVerified:true}])),authority=
  authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],readProfileProjection:async uid=>controls.profiles[uid],
    readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:controls.routeRefs[recipientUid],status:'active',verified:true,version:1})}),
  composer=envelopesApi.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy}),db=new FakeDb({[eventPath]:event});
  await pending.createPrivilegedFactorRecoveryPendingEnvelopeStore({db,composer}).persist(event);const set=await composer.compose(event),envelope=set[0],requestInput={event,envelopeId:envelope.envelopeId};
  const jobStore=jobs.createPrivilegedFactorRecoveryDeliveryJobStore({db,composer,randomBytes:length=>new Uint8Array(length).fill(random++),now:()=>clock,leaseSeconds:30});
  await jobStore.prepare(requestInput);const lease=await jobStore.lease(requestInput),job=clone(db.rows.get(`${jobs.JOB_COLLECTION}/${lease.jobId}`)),
    request=transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock}).createRequest({event,envelopes:set,envelopeId:envelope.envelopeId,job,leaseToken:lease.leaseToken}),
    providerResult={deliveryIdempotencyKey:request.deliveryIdempotencyKey,requestId:request.requestId,attempt:request.attempt,status:'accepted',providerRef:'a'.repeat(64)},
    input={event,envelopeId:envelope.envelopeId,job,leaseToken:lease.leaseToken,request,providerResult},store=
    receipts.createPrivilegedFactorRecoveryAcceptedReceiptStore({db,composer,now:()=>clock});return{db,store,input,controls,envelope,job,lease,set,setClock:value=>clock=value};}
function receiptPath(requestId){return`${receipts.RECEIPT_COLLECTION}/${requestId}`;}
function jobPath(jobId){return`${jobs.JOB_COLLECTION}/${jobId}`;}
test('accepted receipt creation and exact job delivery transition are atomic',async()=>{const env=await setup(),result=await env.store.complete(env.input),receipt=env.db.rows.get(receiptPath(env.input.request.requestId)),job=env.db.rows.get(jobPath(env.job.jobId));
  assert.deepEqual(result,{status:'CREATED',deliveryIdempotencyKey:env.input.request.deliveryIdempotencyKey,requestId:env.input.request.requestId});
  assert.equal(receipt.acceptedAt,3_300_000_100);assert.equal(receipt.providerRef,'a'.repeat(64));assert.equal(job.status,'delivered');
  assert.equal(job.deliveredAt,receipt.acceptedAt);assert.equal(job.updatedAt,receipt.acceptedAt);assert.equal(job.leaseTokenHash,env.job.leaseTokenHash);
  assert.equal(job.deliveryIdempotencyKey,receipt.deliveryIdempotencyKey);assert.equal(job.receiptRequestId,receipt.requestId);
  assert.equal(job.providerRef,receipt.providerRef);assert.equal(job.acceptedAt,receipt.acceptedAt);
  assert.deepEqual(Object.keys(receipt).sort(),['acceptedAt','attempt','deliveryIdempotencyKey','providerRef','requestId','schemaVersion','status'].sort());
  const serialized=JSON.stringify(receipt);for(const forbidden of [env.input.leaseToken,env.envelope.title,env.envelope.body,event.eventId,event.operationId,event.subjectUid,env.envelope.recipientUid])
    assert.equal(serialized.includes(forbidden),false);});
test('exact committed replay is bounded after lease expiry and performs no write',async()=>{const env=await setup();await env.store.complete(env.input);env.setClock(env.job.leaseExpiresAt+100);
  const before=clone([...env.db.rows]),writes=env.db.writeCalls;assert.deepEqual(await env.store.complete(env.input),{status:'EXISTS',
    deliveryIdempotencyKey:env.input.request.deliveryIdempotencyKey,requestId:env.input.request.requestId});assert.deepEqual([...env.db.rows],before);
  assert.equal(env.db.writeCalls,writes);});
test('concurrent completion has one atomic creator and one exact replay',async()=>{const env=await setup(),results=await Promise.all([env.store.complete(env.input),env.store.complete(env.input)]);
  assert.deepEqual(results.map(row=>row.status).sort(),['CREATED','EXISTS']);assert.equal([...env.db.rows.keys()].filter(path=>path.startsWith(`${receipts.RECEIPT_COLLECTION}/`)).length,1);});
test('authority route event manifest and any envelope drift deny with zero mutation',async()=>{for(const mode of ['authority','route','event','manifest','envelope']){const env=await setup();
  if(mode==='authority')env.controls.profiles['admin-b'].disabled=true;if(mode==='route')env.controls.routeRefs['admin-a']='4'.repeat(64);
  if(mode==='event')env.db.rows.get(eventPath).createdAt++;if(mode==='manifest')env.db.rows.get(`${pending.MANIFEST_COLLECTION}/${event.eventId}`).envelopeCount=2;
  if(mode==='envelope'){const path=[...env.db.rows.keys()].find(key=>key.startsWith(`${pending.ENVELOPE_COLLECTION}/`));env.db.rows.get(path).title='Changed';}
  const before=clone([...env.db.rows]);await assert.rejects(env.store.complete(env.input),denied);assert.deepEqual([...env.db.rows],before);}});
test('request provider lease and job cross-binding mutations deny without writes',async()=>{for(const mutate of [x=>{x.request.requestId='f'.repeat(64)},
  x=>{x.request.deliveryIdempotencyKey='f'.repeat(64)},x=>{x.providerResult.requestId='f'.repeat(64)},x=>{x.providerResult.deliveryIdempotencyKey='f'.repeat(64)},
  x=>{x.providerResult.attempt=2},x=>{x.providerResult.status='queued'},x=>{x.job.attempts=2},x=>{x.leaseToken='A'.repeat(43)},x=>{x.extra=true}]){
  const env=await setup(),value=clone(env.input);mutate(value);const before=clone([...env.db.rows]);await assert.rejects(env.store.complete(value),denied);
  assert.deepEqual([...env.db.rows],before);}});
test('expired lease and invalid provider reference deny before receipt or delivery mutation',async()=>{for(const mode of ['expired','provider-ref','provider-error']){const env=await setup();
  if(mode==='expired')env.setClock(env.job.leaseExpiresAt+1);if(mode==='provider-ref')env.input.providerResult.providerRef='not-opaque';
  if(mode==='provider-error')env.input.providerResult.error='private provider failure';const before=clone([...env.db.rows]);await assert.rejects(env.store.complete(env.input),denied);
  assert.deepEqual([...env.db.rows],before);assert.equal(env.db.rows.has(receiptPath(env.input.request.requestId)),false);assert.equal(env.db.rows.get(jobPath(env.job.jobId)).status,'leased');}});
test('receipt and delivered-job collisions or partial states deny fail closed',async()=>{for(const mode of ['receipt','job','receipt-only','job-only']){const env=await setup(),path=receiptPath(env.input.request.requestId);
  if(mode==='receipt')env.db.rows.set(path,{bad:true});if(mode==='job')env.db.rows.get(jobPath(env.job.jobId)).status='failed';if(mode==='receipt-only'){
    const expected=transport.createPrivilegedFactorRecoveryTransportContract({now:()=>env.job.leaseStartedAt}).acceptReceipt({event:env.input.event,
      envelopes:env.set,envelopeId:env.input.envelopeId,job:env.input.job,leaseToken:env.input.leaseToken,request:env.input.request,providerResult:env.input.providerResult});
    env.db.rows.set(path,expected);}if(mode==='job-only')env.db.rows.set(jobPath(env.job.jobId),{...env.job,status:'delivered',updatedAt:env.job.leaseStartedAt,deliveredAt:env.job.leaseStartedAt});
  const before=clone([...env.db.rows]);await assert.rejects(env.store.complete(env.input),denied);assert.deepEqual([...env.db.rows],before);}});
test('write fault rolls back both records and ambiguous commit recovers exactly',async()=>{let env=await setup();env.db.failWriteAt=2;const before=clone([...env.db.rows]);
  await assert.rejects(env.store.complete(env.input),denied);assert.deepEqual([...env.db.rows],before);env=await setup();env.db.throwAfterCommit=true;
  assert.deepEqual(await env.store.complete(env.input),{status:'EXISTS',deliveryIdempotencyKey:env.input.request.deliveryIdempotencyKey,requestId:env.input.request.requestId});
  assert.equal(env.db.rows.get(jobPath(env.job.jobId)).status,'delivered');assert.ok(env.db.rows.has(receiptPath(env.input.request.requestId)));});
test('accepted receipt store is exact named local and has no provider network query or logging',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-accepted-receipt-store.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-accepted-receipt-store/);assert.doesNotMatch(source,/email|phone|address|credential|proofId|recoveryCode|pepper|factorUid|metadata/i);
  assert.doesNotMatch(source,/\.where\(|\.list|\.delete\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|setInterval|setTimeout|provider\.|send\(/i);});
