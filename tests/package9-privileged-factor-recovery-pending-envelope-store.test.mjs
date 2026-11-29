import test from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import fs from 'node:fs';
const require=createRequire(import.meta.url),events=require('../functions/privileged-factor-recovery-security-event'),authorities=
  require('../functions/privileged-factor-recovery-recipient-authority'),routes=require('../functions/privileged-factor-recovery-route-policy'),
  envelopes=require('../functions/privileged-factor-recovery-delivery-envelope'),stores=require('../functions/privileged-factor-recovery-pending-envelope-store'),
  denied=e=>e?.code==='permission-denied',clone=v=>v===undefined?undefined:structuredClone(v),now=3_000_000_000;
const event=events.createPrivilegedFactorRecoverySecurityEvent({eventType:'RECOVERY_STARTED',operationId:'a'.repeat(64),subjectUid:'target',
  action:'lost-factor-recovery',createdAt:now}),eventPath=`${stores.EVENT_COLLECTION}/${event.eventId}`;
class FakeDb{constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([key,value])=>[key,clone(value)]));this.queue=Promise.resolve();
    this.transactionCalls=0;this.createCalls=0;this.failCreateAt=0;}
  collection(name){return{doc:id=>({path:`${name}/${id}`})};}
  async runTransaction(callback){this.transactionCalls++;const run=this.queue.then(async()=>{const work=new Map([...this.rows].map(([key,value])=>[key,clone(value)]));
    let creates=0;const tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),create:(ref,value)=>{creates++;this.createCalls++;
      if(this.failCreateAt===creates)throw new Error('fault');if(work.has(ref.path))throw new Error('collision');work.set(ref.path,clone(value));}};
    const result=await callback(tx);this.rows=work;return result;});this.queue=run.catch(()=>{});return run;}}
function composer(routeRefs={'admin-a':'1'.repeat(64),'admin-b':'2'.repeat(64),target:'3'.repeat(64)}){const profiles={target:{uid:'target',role:'admin',accessLevel:'admin',accountState:'factor-recovery-pending',disabled:true},
  'admin-a':{uid:'admin-a',role:'admin',accessLevel:'admin',accountState:'active',disabled:false},
  'admin-b':{uid:'admin-b',role:'admin',accessLevel:'admin',accountState:'active',disabled:false}},users=Object.fromEntries(Object.keys(profiles).map(uid=>
    [uid,{uid,disabled:false,emailVerified:true}])),authority=authorities.createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids:['admin-a','admin-b'],
    readProfileProjection:async uid=>profiles[uid],readAuthUserProjection:async uid=>users[uid]}),routePolicy=routes.createPrivilegedFactorRecoveryRoutePolicy({recipientAuthority:authority,
    readRouteProjection:async(recipientUid,routeKind)=>({recipientUid,routeKind,routeRef:routeRefs[recipientUid],status:'active',verified:true,version:1})});
  return envelopes.createPrivilegedFactorRecoveryDeliveryEnvelopeComposer({routePolicy});}
function setup(db=new FakeDb({[eventPath]:event}),value=composer()){return{db,store:stores.createPrivilegedFactorRecoveryPendingEnvelopeStore({db,composer:value})};}
function envelopeEntries(db){return[...db.rows].filter(([key])=>key.startsWith(`${stores.ENVELOPE_COLLECTION}/`));}
test('exact event composes internally and atomically creates the complete named envelope set',async()=>{const env=setup(),expected=await composer().compose(event),result=await env.store.persist(event);
  assert.deepEqual(result,{status:'CREATED',envelopeCount:3,routeSetId:expected[0].routeSetId});assert.deepEqual(env.db.rows.get(eventPath),event);
  assert.deepEqual(envelopeEntries(env.db).map(([,value])=>value),expected);assert.deepEqual(env.db.rows.get(`${stores.MANIFEST_COLLECTION}/${event.eventId}`),
    {schemaVersion:stores.MANIFEST_SCHEMA,eventId:event.eventId,routeSetId:expected[0].routeSetId,envelopeCount:3,envelopeIds:expected.map(row=>row.envelopeId)});
  assert.equal(env.db.createCalls,4);});
test('exact all-present replay is bounded and concurrent creation has one atomic winner',async()=>{let env=setup();await env.store.persist(event);const before=env.db.createCalls;
  assert.deepEqual(await env.store.persist(event),{status:'EXISTS',envelopeCount:3,routeSetId:envelopeEntries(env.db)[0][1].routeSetId});
  assert.equal(env.db.createCalls,before);env=setup();const results=await Promise.all([env.store.persist(event),env.store.persist(event)]);
  assert.deepEqual(results.map(row=>row.status).sort(),['CREATED','EXISTS']);assert.equal(envelopeEntries(env.db).length,3);});
test('missing or corrupt immutable source event denies before every write',async()=>{for(const source of [undefined,{...event,createdAt:event.createdAt+1}]){
  const db=new FakeDb(source?{[eventPath]:source}:{}),env=setup(db),before=clone([...db.rows]);await assert.rejects(env.store.persist(event),denied);
  assert.deepEqual([...db.rows],before);assert.equal(db.createCalls,0);}});
test('mixed presence collision and mutation deny with zero transactional changes',async()=>{for(const mode of ['missing-one','mutated']){const env=setup();await env.store.persist(event);
  const entries=envelopeEntries(env.db);if(mode==='missing-one')env.db.rows.delete(entries[0][0]);else env.db.rows.get(entries[0][0]).title='Changed';
  const before=clone([...env.db.rows]);env.db.createCalls=0;await assert.rejects(env.store.persist(event),denied);assert.deepEqual([...env.db.rows],before);
  assert.equal(env.db.createCalls,0);}});
test('event manifest prevents a second valid set after route authority output changes',async()=>{const env=setup();await env.store.persist(event);
  const before=clone([...env.db.rows]),changed=composer({'admin-a':'4'.repeat(64),'admin-b':'5'.repeat(64),target:'6'.repeat(64)}),
    retry=stores.createPrivilegedFactorRecoveryPendingEnvelopeStore({db:env.db,composer:changed});await assert.rejects(retry.persist(event),denied);
  assert.deepEqual([...env.db.rows],before);assert.equal(envelopeEntries(env.db).length,3);});
test('manifest corruption and envelope collision without a manifest deny with zero writes',async()=>{for(const mode of ['manifest','collision']){const env=setup();
  if(mode==='manifest'){await env.store.persist(event);env.db.rows.get(`${stores.MANIFEST_COLLECTION}/${event.eventId}`).envelopeCount=2;}
  else{const row=(await composer().compose(event))[0];env.db.rows.set(`${stores.ENVELOPE_COLLECTION}/${row.envelopeId}`,clone(row));}
  const before=clone([...env.db.rows]);env.db.createCalls=0;await assert.rejects(env.store.persist(event),denied);assert.deepEqual([...env.db.rows],before);
  assert.equal(env.db.createCalls,0);}});
test('malformed composer sets caller rows and mid-create faults cannot partially persist',async()=>{const good=await composer().compose(event),bad={compose:async()=>good.map((row,index)=>
    index?row:{...row,routeCount:2})},db=new FakeDb({[eventPath]:event}),malformed=setup(db,bad);await assert.rejects(malformed.store.persist(event),denied);
  assert.equal(db.transactionCalls,0);await assert.rejects(malformed.store.persist(event,good),denied);assert.equal(db.transactionCalls,0);
  const fault=setup();fault.db.failCreateAt=2;await assert.rejects(fault.store.persist(event),denied);assert.deepEqual([...fault.db.rows],[[eventPath,event]]);});
test('store is local unwired create-only and grants no future delivery authority',()=>{const source=fs.readFileSync(new URL(
  '../functions/privileged-factor-recovery-pending-envelope-store.js',import.meta.url),'utf8'),index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-pending-envelope-store/);assert.doesNotMatch(source,/email|phone|address|credential|proofId|capability|recoveryCode|pepper|factorUid|token|metadata/i);
  assert.doesNotMatch(source,/\.where\(|\.list|(?:tx|db|ref)\.(?:set|update|delete)\(|onCall|onRequest|fetch\(|https?:|console\.|logger\.|lease|retry|transport/i);});
