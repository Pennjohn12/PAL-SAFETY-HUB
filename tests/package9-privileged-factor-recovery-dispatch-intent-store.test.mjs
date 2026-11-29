import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopes=require('../functions/privileged-factor-recovery-delivery-envelope'),pending=require('../functions/privileged-factor-recovery-pending-envelope-store'),
  jobs=require('../functions/privileged-factor-recovery-delivery-job-store'),transport=require('../functions/privileged-factor-recovery-transport-contract'),
  intent=require('../functions/privileged-factor-recovery-dispatch-intent-store'),receipt=require('../functions/privileged-factor-recovery-accepted-receipt-evidence'),
  clone=v=>v===undefined?undefined:structuredClone(v),denied=e=>e?.code==='permission-denied';
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'7'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:3_600_000_000}),eventPath=`${pending.EVENT_COLLECTION}/${event.eventId}`;
class FakeDb{constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([key,value])=>[key,clone(value)]));this.queue=Promise.resolve();this.writes=0;
  this.failCreate=false;this.throwAfterCommit=false;this.beforeRead=null;}
  collection(name){return{doc:id=>({path:`${name}/${id}`})};}
  async runTransaction(callback){const run=this.queue.then(async()=>{if(this.beforeRead){const action=this.beforeRead;this.beforeRead=null;action(this.rows);}
    const work=new Map([...this.rows].map(([key,value])=>[key,clone(value)])),tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),
      create:(ref,value)=>{if(this.failCreate)throw new Error('fault');if(work.has(ref.path))throw new Error('collision');this.writes++;work.set(ref.path,clone(value));},
      update:(ref,value)=>{if(!work.has(ref.path))throw new Error('missing');this.writes++;work.set(ref.path,{...work.get(ref.path),...clone(value)});}};
    const result=await callback(tx);this.rows=work;if(this.throwAfterCommit){this.throwAfterCommit=false;throw new Error('ambiguous');}return result;});
    this.queue=run.catch(()=>{});return run;}}
async function setup(){let clock=3_600_000_100,random=1;const controls={routeRefs:{'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)},
  profiles:{target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
    'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
    'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}}},users=
  Object.fromEntries(Object.keys(controls.profiles).map(uid=>[uid,{uid,disabled:false,emailVerified:true}])),authority=
  authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],readProfileProjection:async uid=>controls.profiles[uid],
    readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:controls.routeRefs[recipientUid],status:'active',verified:true,version:1})}),
  composer=envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy}),db=new FakeDb({[eventPath]:event});
  await pending.createPrivilegedFactorRecoveryPendingEnvelopeStore({db,composer}).persist(event);const set=await composer.compose(event),envelope=set[0],requestInput={event,envelopeId:envelope.envelopeId},
    jobStore=jobs.createPrivilegedFactorRecoveryDeliveryJobStore({db,composer,randomBytes:length=>new Uint8Array(length).fill(random++),now:()=>clock,leaseSeconds:30});
  await jobStore.prepare(requestInput);const lease=await jobStore.lease(requestInput),job=clone(db.rows.get(`${jobs.JOB_COLLECTION}/${lease.jobId}`)),
    request=transport.createPrivilegedFactorRecoveryTransportContract({now:()=>clock}).createRequest({event,envelopes:set,envelopeId:envelope.envelopeId,job,
      leaseToken:lease.leaseToken}),input={event,envelopeId:envelope.envelopeId,job,leaseToken:lease.leaseToken,request},store=
    intent.createPrivilegedFactorRecoveryDispatchIntentStore({db,composer,now:()=>clock});return{db,store,jobStore,input,controls,set,envelope,
      setClock:value=>clock=value,getClock:()=>clock};}
function intentRows(env){return[...env.db.rows].filter(([key])=>key.startsWith(`${intent.INTENT_COLLECTION}/`));}
test('one exact intent is immutable and replay is observation only even after expiry',async()=>{const env=await setup(),first=await env.store.register(env.input),row=intentRows(env)[0][1],writes=env.db.writes;
  assert.deepEqual(first,{status:'CREATED',intentId:row.intentId,automaticRetry:false,dispatchAuthorized:false});
  assert.deepEqual(Object.keys(row).sort(),['schemaVersion','intentId','eventId','envelopeId','jobId','deliveryIdempotencyKey','requestId','attempt',
    'leaseTokenHash','jobCreatedAt','leaseStartedAt','leaseExpiresAt','recordedAt'].sort());env.setClock(env.input.job.leaseExpiresAt+100);
  assert.deepEqual(await env.store.register(env.input),{...first,status:'EXISTS'});assert.equal(env.db.writes,writes);const serialized=JSON.stringify(row);
  for(const forbidden of [env.input.leaseToken,env.envelope.title,env.envelope.body,event.operationId,event.subjectUid,env.envelope.recipientUid])
    assert.equal(serialized.includes(forbidden),false);});
test('concurrency and ambiguous commit create exactly one intent',async()=>{let env=await setup(),results=await Promise.all([env.store.register(env.input),env.store.register(env.input)]);
  assert.deepEqual(results.map(x=>x.status).sort(),['CREATED','EXISTS']);assert.equal(intentRows(env).length,1);env=await setup();env.db.throwAfterCommit=true;
  assert.equal((await env.store.register(env.input)).status,'EXISTS');assert.equal(intentRows(env).length,1);});
test('prior intent blocks later lease without a second create even after expiry',async()=>{const env=await setup(),first=await env.store.register(env.input);
  env.setClock(env.input.job.leaseExpiresAt+1);const lease=await env.jobStore.lease({event,envelopeId:env.envelope.envelopeId}),job=
    clone(env.db.rows.get(`${jobs.JOB_COLLECTION}/${lease.jobId}`)),request=transport.createPrivilegedFactorRecoveryTransportContract({now:env.getClock}).createRequest({
      event,envelopes:env.set,envelopeId:env.envelope.envelopeId,job,leaseToken:lease.leaseToken}),second={event,envelopeId:env.envelope.envelopeId,job,
      leaseToken:lease.leaseToken,request},writes=env.db.writes;
  assert.deepEqual(await env.store.register(second),{status:'RECONCILIATION_REQUIRED',intentId:first.intentId,automaticRetry:false,dispatchAuthorized:false});
  assert.equal(intentRows(env).length,1);assert.equal(env.db.writes,writes);});
test('server time is inclusive at both lease ends and expired new creation denies',async()=>{for(const at of ['start','end','expired']){
  const env=await setup();env.setClock(at==='start'?env.input.job.leaseStartedAt:env.input.job.leaseExpiresAt+(at==='expired'?1:0));
  if(at==='expired'){await assert.rejects(env.store.register(env.input),denied);assert.equal(intentRows(env).length,0);}else{
    assert.equal((await env.store.register(env.input)).status,'CREATED');assert.equal(intentRows(env)[0][1].recordedAt,env.getClock());}}});
test('coherent key request substitution and prior-intent corruption deny',async()=>{let env=await setup(),value=clone(env.input);
  value.request.deliveryIdempotencyKey='f'.repeat(64);value.request.requestId='e'.repeat(64);await assert.rejects(env.store.register(value),denied);
  env=await setup();await env.store.register(env.input);intentRows(env)[0][1].deliveryIdempotencyKey='f'.repeat(64);const before=clone([...env.db.rows]);
  await assert.rejects(env.store.register(env.input),denied);assert.deepEqual([...env.db.rows],before);});
test('current authority route event manifest envelope job and receipt drift deny without write',async()=>{for(const mode of ['authority','route','event','manifest','envelope','job','receipt']){
  const env=await setup();if(mode==='authority')env.controls.profiles['admin-b'].disabled=true;if(mode==='route')env.controls.routeRefs['admin-a']='4'.repeat(64);
  if(mode==='event')env.db.rows.get(eventPath).createdAt++;if(mode==='manifest')env.db.rows.get(`${pending.MANIFEST_COLLECTION}/${event.eventId}`).envelopeCount++;
  if(mode==='envelope')env.db.rows.get(`${pending.ENVELOPE_COLLECTION}/${env.set[1].envelopeId}`).title='Changed';
  if(mode==='job')env.db.rows.get(`${jobs.JOB_COLLECTION}/${env.input.job.jobId}`).leaseTokenHash='f'.repeat(64);
  if(mode==='receipt')env.db.rows.set(`${receipt.RECEIPT_COLLECTION}/${env.input.request.requestId}`,{bad:true});const before=clone([...env.db.rows]);
  await assert.rejects(env.store.register(env.input),denied);assert.deepEqual([...env.db.rows],before);assert.equal(intentRows(env).length,0);}});
test('wrong token request lease and caller schema deny before mutation',async()=>{for(const mutate of [x=>{x.leaseToken='A'.repeat(43)},
  x=>{x.request.requestId='f'.repeat(64)},x=>{x.request.deliveryIdempotencyKey='f'.repeat(64)},x=>{x.job.leaseExpiresAt++},
  x=>{x.job.jobId='f'.repeat(64)},x=>{x.extra=true}]){const env=await setup(),value=clone(env.input);mutate(value);
  await assert.rejects(env.store.register(value),denied);assert.equal(intentRows(env).length,0);}});
test('malformed current and later slot collisions deny without writes',async()=>{for(const mode of ['current','later']){const env=await setup(),first=await env.store.register(env.input),row=intentRows(env)[0][1];
  if(mode==='current')row.requestId='f'.repeat(64);else{const laterId=require('node:crypto').createHash('sha256').update(JSON.stringify([
    intent.INTENT_SCHEMA,env.input.job.jobId,2])).digest('hex');env.db.rows.set(`${intent.INTENT_COLLECTION}/${laterId}`,{bad:true});}
  const before=clone([...env.db.rows]),writes=env.db.writes;await assert.rejects(env.store.register(env.input),denied);
  assert.deepEqual([...env.db.rows],before);assert.equal(env.db.writes,writes);assert.ok(first.intentId);}});
test('write fault and transaction-fresh job drift leave no intent',async()=>{let env=await setup();env.db.failCreate=true;
  await assert.rejects(env.store.register(env.input),denied);assert.equal(intentRows(env).length,0);env=await setup();env.db.beforeRead=rows=>{
    rows.get(`${jobs.JOB_COLLECTION}/${env.input.job.jobId}`).leaseTokenHash='f'.repeat(64);};await assert.rejects(env.store.register(env.input),denied);
  assert.equal(intentRows(env).length,0);});
test('module is local named create-only and unwired',()=>{const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-dispatch-intent-store.js',import.meta.url),'utf8'),
  index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');assert.doesNotMatch(index,/privileged-factor-recovery-dispatch-intent-store/);
  assert.doesNotMatch(source,/\.where\(|\.list|(?:tx|db|ref)\.(?:delete|update|set)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|setInterval|setTimeout|send\(/i);});
