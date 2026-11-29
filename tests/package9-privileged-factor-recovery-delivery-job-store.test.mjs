import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopes=require('../functions/privileged-factor-recovery-delivery-envelope'),pending=require('../functions/privileged-factor-recovery-pending-envelope-store'),
  jobs=require('../functions/privileged-factor-recovery-delivery-job-store'),transport=require('../functions/privileged-factor-recovery-transport-contract'),
  accepted=require('../functions/privileged-factor-recovery-accepted-receipt-store'),evidence=require('../functions/privileged-factor-recovery-accepted-receipt-evidence'),
  identity=require('../functions/privileged-factor-recovery-transport-identity'),clone=v=>v===undefined?undefined:structuredClone(v),
  denied=e=>e?.code==='permission-denied';
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'b'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:3_100_000_000}),eventPath=`${pending.EVENT_COLLECTION}/${event.eventId}`;
class FakeDb{constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([key,value])=>[key,clone(value)]));this.queue=Promise.resolve();
    this.throwAfterCommit=false;this.writeCalls=0;}
  collection(name){return{doc:id=>({path:`${name}/${id}`,get:async()=>({exists:this.rows.has(`${name}/${id}`),data:()=>clone(this.rows.get(`${name}/${id}`))})})};}
  async runTransaction(callback){const run=this.queue.then(async()=>{const work=new Map([...this.rows].map(([key,value])=>[key,clone(value)]));
    const tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),create:(ref,value)=>{this.writeCalls++;
      if(work.has(ref.path))throw new Error('collision');work.set(ref.path,clone(value));},update:(ref,value)=>{this.writeCalls++;
      if(!work.has(ref.path))throw new Error('missing');work.set(ref.path,{...work.get(ref.path),...clone(value)});}};const result=await callback(tx);this.rows=work;
    if(this.throwAfterCommit){this.throwAfterCommit=false;throw new Error('ambiguous');}return result;});this.queue=run.catch(()=>{});return run;}}
async function setup(){let clock=3_100_000_100,random=1;const controls={routeRefs:{'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)},
  profiles:{target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
    'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
    'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}}};
  const users=Object.fromEntries(Object.keys(controls.profiles).map(uid=>[uid,{uid,disabled:false,emailVerified:true}])),authority=
    authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],readProfileProjection:async uid=>controls.profiles[uid],
      readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
      readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:controls.routeRefs[recipientUid],status:'active',verified:true,version:1})}),
    composer=envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy}),db=new FakeDb({[eventPath]:event});
  await pending.createPrivilegedFactorRecoveryPendingEnvelopeStore({db,composer}).persist(event);const current=await composer.compose(event),envelope=current[0],request={event,envelopeId:envelope.envelopeId},
    store=jobs.createPrivilegedFactorRecoveryDeliveryJobStore({db,composer,randomBytes:length=>new Uint8Array(length).fill(random++),now:()=>clock,leaseSeconds:30});
  return{db,store,composer,current,controls,envelope,request,setClock:value=>clock=value,getClock:()=>clock};}
function jobPath(envelopeId){return`${jobs.JOB_COLLECTION}/${jobs.derivePrivilegedFactorRecoveryDeliveryJobId(envelopeId)}`;}
async function complete(env,envelope=env.envelope){const operation={event,envelopeId:envelope.envelopeId};await env.store.prepare(operation);const lease=await env.store.lease(operation),
  job=clone(env.db.rows.get(jobPath(envelope.envelopeId))),
  request=transport.createPrivilegedFactorRecoveryTransportContract({now:env.getClock}).createRequest({event,envelopes:env.current,
    envelopeId:envelope.envelopeId,job,leaseToken:lease.leaseToken}),providerResult={deliveryIdempotencyKey:request.deliveryIdempotencyKey,
    requestId:request.requestId,attempt:request.attempt,status:'accepted',providerRef:'a'.repeat(64)};
  await accepted.createPrivilegedFactorRecoveryAcceptedReceiptStore({db:env.db,composer:env.composer,now:env.getClock}).complete({event,envelopeId:envelope.envelopeId,
    job,leaseToken:lease.leaseToken,request,providerResult});return{envelope,operation,lease,job,request,receiptPath:`${evidence.RECEIPT_COLLECTION}/${request.requestId}`};}
test('prepare creates one exact deterministic pending job and exact replay is bounded',async()=>{const env=await setup(),first=await env.store.prepare(env.request),path=jobPath(env.envelope.envelopeId),job=env.db.rows.get(path);
  assert.deepEqual(first,{status:'CREATED',jobId:jobs.derivePrivilegedFactorRecoveryDeliveryJobId(env.envelope.envelopeId)});
  assert.equal(job.status,'pending');assert.equal(job.attempts,0);assert.equal(job.maxAttempts,3);assert.equal(job.leaseTokenHash,null);assert.equal(job.leaseStartedAt,null);
  assert.deepEqual(await env.store.prepare(env.request),{status:'EXISTS',jobId:first.jobId});});
test('concurrent lease has one winner and stores only the token hash',async()=>{const env=await setup();await env.store.prepare(env.request);
  const results=await Promise.all([env.store.lease(env.request),env.store.lease(env.request)]),lease=results.find(row=>row.status==='LEASED');
  assert.equal(results.filter(row=>row.status==='LEASED').length,1);assert.equal(results.filter(row=>row.status==='BUSY').length,1);const stored=
    env.db.rows.get(jobPath(env.envelope.envelopeId));assert.notEqual(stored.leaseTokenHash,lease.leaseToken);assert.equal(JSON.stringify(stored).includes(lease.leaseToken),false);
  assert.equal(Object.hasOwn(env.store,'markDelivered'),false);});
test('expired lease takeover fences the stale worker',async()=>{const env=await setup();await env.store.prepare(env.request);const first=await env.store.lease(env.request);
  env.setClock(first.leaseExpiresAt+1);const second=await env.store.lease(env.request);assert.equal(second.status,'LEASED');assert.equal(second.attempt,2);
  const stored=env.db.rows.get(jobPath(env.envelope.envelopeId));assert.equal(stored.attempts,2);assert.notEqual(stored.leaseTokenHash,first.leaseToken);
  assert.equal(JSON.stringify(stored).includes(first.leaseToken),false);assert.equal(second.status,'LEASED');});
test('three expired attempts transition exactly once to terminal failed',async()=>{const env=await setup();await env.store.prepare(env.request);const leases=[];
  for(let attempt=1;attempt<=3;attempt++){const leased=await env.store.lease(env.request);leases.push(leased);assert.equal(leased.attempt,attempt);env.setClock(leased.leaseExpiresAt+1);}
  assert.deepEqual(await env.store.lease(env.request),{status:'FAILED'});assert.deepEqual(await env.store.lease(env.request),{status:'FAILED'});
  const stored=env.db.rows.get(jobPath(env.envelope.envelopeId));assert.equal(stored.status,'failed');assert.equal(stored.attempts,3);
  assert.equal(Object.hasOwn(env.store,'markDelivered'),false);});
test('authority route source manifest envelope-set collision and malformed state drift deny without mutation',async()=>{for(const mode of ['authority','route','event','manifest','envelope','sibling','collision']){
  const env=await setup(),path=jobPath(env.envelope.envelopeId);if(mode==='collision')env.db.rows.set(path,{bad:true});else await env.store.prepare(env.request);
  if(mode==='authority')env.controls.profiles['admin-b'].disabled=true;if(mode==='route')env.controls.routeRefs['admin-a']='4'.repeat(64);
  if(mode==='event')env.db.rows.get(eventPath).createdAt++;if(mode==='manifest')env.db.rows.get(`${pending.MANIFEST_COLLECTION}/${event.eventId}`).envelopeCount=2;
  if(mode==='envelope')env.db.rows.get(`${pending.ENVELOPE_COLLECTION}/${env.envelope.envelopeId}`).title='Changed';
  if(mode==='sibling'){const sibling=[...env.db.rows.keys()].find(path=>path.startsWith(`${pending.ENVELOPE_COLLECTION}/`)&&!path.endsWith(env.envelope.envelopeId));
    env.db.rows.get(sibling).title='Changed';}
  const expected=clone([...env.db.rows]);await assert.rejects((mode==='collision'?env.store.prepare(env.request):env.store.lease(env.request)),denied);
  assert.deepEqual([...env.db.rows],expected);}});
test('missing manifest and regressing server time deny without mutation',async()=>{let env=await setup();await env.store.prepare(env.request);
  env.db.rows.delete(`${pending.MANIFEST_COLLECTION}/${event.eventId}`);let before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);
  assert.deepEqual([...env.db.rows],before);env=await setup();await env.store.prepare(env.request);const lease=await env.store.lease(env.request);
  env.setClock(3_100_000_099);before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);
  assert.deepEqual([...env.db.rows],before);assert.equal(lease.status,'LEASED');});
test('ambiguous prepare and lease commits recover without duplicate mutation',async()=>{const env=await setup();env.db.throwAfterCommit=true;
  assert.deepEqual(await env.store.prepare(env.request),{status:'EXISTS',jobId:jobs.derivePrivilegedFactorRecoveryDeliveryJobId(env.envelope.envelopeId),recovered:true});
  assert.equal((await env.store.prepare(env.request)).status,'EXISTS');env.db.throwAfterCommit=true;
  const lease=await env.store.lease(env.request);assert.equal(lease.status,'LEASED');assert.equal(lease.recovered,true);});
test('delivered observations require the exact named accepted receipt in primary and recovery paths',async()=>{let env=await setup();await complete(env);
  assert.deepEqual(await env.store.lease(env.request),{status:'DELIVERED'});assert.equal((await env.store.prepare(env.request)).status,'EXISTS');
  env.db.throwAfterCommit=true;assert.deepEqual(await env.store.lease(env.request),{status:'DELIVERED'});for(const mode of ['missing','malformed','request','key','ref','attempt','time']){
    env=await setup();const done=await complete(env),receipt=env.db.rows.get(done.receiptPath);if(mode==='missing')env.db.rows.delete(done.receiptPath);
    if(mode==='malformed')receipt.extra=true;if(mode==='request')receipt.requestId='f'.repeat(64);if(mode==='key')receipt.deliveryIdempotencyKey='f'.repeat(64);
    if(mode==='ref')receipt.providerRef='f'.repeat(64);if(mode==='attempt')receipt.attempt++;if(mode==='time')receipt.acceptedAt++;
    const before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);
    env.db.throwAfterCommit=true;await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);}});
test('delivered identity is rederived and denies coherent transplant key request and lease mutations',async()=>{for(const surface of ['prepare','lease','recovery'])for(const mode of ['sibling','paired','token','window']){
  const env=await setup(),done=await complete(env),job=env.db.rows.get(jobPath(env.envelope.envelopeId));if(mode==='sibling'){const sibling=env.current[1],other=await complete(env,sibling),
    otherJob=env.db.rows.get(jobPath(sibling.envelopeId));for(const field of ['deliveryIdempotencyKey','receiptRequestId','providerRef','acceptedAt'])job[field]=otherJob[field];
    job.updatedAt=otherJob.updatedAt;job.deliveredAt=otherJob.deliveredAt;env.db.rows.delete(done.receiptPath);}if(mode==='paired'){const receipt=clone(env.db.rows.get(done.receiptPath)),
    requestId='e'.repeat(64);env.db.rows.delete(done.receiptPath);job.deliveryIdempotencyKey='f'.repeat(64);job.receiptRequestId=requestId;
    receipt.deliveryIdempotencyKey=job.deliveryIdempotencyKey;receipt.requestId=requestId;env.db.rows.set(`${evidence.RECEIPT_COLLECTION}/${requestId}`,receipt);}
  if(mode==='token')job.leaseTokenHash='f'.repeat(64);if(mode==='window')job.leaseExpiresAt++;const before=clone([...env.db.rows]);if(surface==='recovery')env.db.throwAfterCommit=true;
  await assert.rejects(env.store[surface==='prepare'?'prepare':'lease'](env.request),denied);assert.deepEqual([...env.db.rows],before);}});
test('receipt-only state and receipt bindings on every non-delivered state deny',async()=>{for(const status of ['leased','failed']){const env=await setup();await env.store.prepare(env.request);
  let lease;for(let attempt=1;attempt<=(status==='failed'?3:1);attempt++){lease=await env.store.lease(env.request);if(status==='failed'){env.setClock(lease.leaseExpiresAt+1);}}
  if(status==='failed')await env.store.lease(env.request);const job=env.db.rows.get(jobPath(env.envelope.envelopeId)),key=identity.derivePrivilegedFactorRecoveryDeliveryIdempotencyKey(env.envelope),
    requestId=identity.derivePrivilegedFactorRecoveryRequestId(key,job),receipt={schemaVersion:evidence.RECEIPT_SCHEMA,deliveryIdempotencyKey:key,requestId,
      attempt:job.attempts,status:'accepted',providerRef:'a'.repeat(64),acceptedAt:job.leaseStartedAt};env.db.rows.set(`${evidence.RECEIPT_COLLECTION}/${requestId}`,receipt);
  const before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);}
  for(const status of ['pending','leased','failed'])for(const field of ['deliveryIdempotencyKey','receiptRequestId','providerRef','acceptedAt']){
    const env=await setup();await env.store.prepare(env.request);let job=env.db.rows.get(jobPath(env.envelope.envelopeId));
    if(status!=='pending'){for(let attempt=1;attempt<=(status==='failed'?3:1);attempt++){const lease=await env.store.lease(env.request);if(status==='failed')env.setClock(lease.leaseExpiresAt+1);}
      if(status==='failed')await env.store.lease(env.request);job=env.db.rows.get(jobPath(env.envelope.envelopeId));}job[field]=field==='acceptedAt'?job.updatedAt:'a'.repeat(64);
    const before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);}});
test('ambiguous fallback cannot mask corrupted evidence or an unrelated terminal state',async()=>{const env=await setup();await env.store.prepare(env.request);
  for(let attempt=1;attempt<=3;attempt++){const lease=await env.store.lease(env.request);env.setClock(lease.leaseExpiresAt+1);}assert.equal((await env.store.lease(env.request)).status,'FAILED');
  env.db.rows.get(`${pending.MANIFEST_COLLECTION}/${event.eventId}`).routeSetId='f'.repeat(64);const before=clone([...env.db.rows]);
  await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);});
test('jobs require exact event and lease chronology',async()=>{let env=await setup();await env.store.prepare(env.request);let job=env.db.rows.get(jobPath(env.envelope.envelopeId));
  job.createdAt=event.createdAt-1;job.updatedAt=job.createdAt;let before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);
  assert.deepEqual([...env.db.rows],before);for(const [startOffset,duration] of [[0,0],[0,-1],[-1,30],[0,14],[0,301]]){env=await setup();await env.store.prepare(env.request);
  job=env.db.rows.get(jobPath(env.envelope.envelopeId));job.status='failed';job.attempts=3;job.leaseTokenHash='f'.repeat(64);
  job.leaseStartedAt=job.createdAt+startOffset;job.leaseExpiresAt=job.leaseStartedAt+duration;job.updatedAt=Math.max(job.createdAt+1,job.leaseExpiresAt+1);
  job.failedAt=job.updatedAt;before=clone([...env.db.rows]);
  await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);}for(const status of ['delivered','failed']){
  env=await setup();await env.store.prepare(env.request);
  const lease=await env.store.lease(env.request);job=env.db.rows.get(jobPath(env.envelope.envelopeId));job.status=status;job.attempts=status==='failed'?3:1;
  job.updatedAt=status==='delivered'?lease.leaseExpiresAt+1:lease.leaseExpiresAt;job.deliveredAt=status==='delivered'?lease.leaseExpiresAt+1:null;
  job.failedAt=status==='failed'?lease.leaseExpiresAt:null;
  before=clone([...env.db.rows]);await assert.rejects(env.store.lease(env.request),denied);assert.deepEqual([...env.db.rows],before);}env=await setup();await env.store.prepare(env.request);
  for(let attempt=1;attempt<=3;attempt++){const lease=await env.store.lease(env.request);env.setClock(lease.leaseExpiresAt+1);}
  assert.deepEqual(await env.store.lease(env.request),{status:'FAILED'});assert.deepEqual(await env.store.lease(env.request),{status:'FAILED'});});
test('job state machine is local exact-named and has no transport scheduler query or logging',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-delivery-job-store.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-delivery-job-store/);assert.doesNotMatch(source,/email|phone|address|credential|proofId|capability|recoveryCode|pepper|factorUid|metadata/i);
  assert.doesNotMatch(source,/\.where\(|\.list|\.delete\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|setInterval|setTimeout|provider(?!Ref)|send\(/i);});
