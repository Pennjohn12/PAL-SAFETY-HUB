import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const {createPrivilegedFactorRecoveryAccessStore}=require('../functions/privileged-factor-recovery-access-store');
const {POLICY_VERSION,derivePrivilegedFactorOperationId}=require('../functions/privileged-factor-recovery-policy');
const clone=value=>value===undefined?undefined:structuredClone(value);
let clock=2_300_000_000;
const before=[{uid:'old-factor',factorId:'totp'}];
const operationId=derivePrivilegedFactorOperationId({subjectUid:'admin-target',subjectRole:'admin',
  subjectAccessLevel:'admin',action:'lost-factor-recovery',oldFactorUid:'old-factor',
  newFactor:{uid:'new-factor',factorId:'totp'},beforeFactors:before,idempotencyKey:'ACCESS_STORE_123456'});
const op={policyVersion:POLICY_VERSION,operationId,requestFingerprint:operationId,idempotencyKey:'ACCESS_STORE_123456',
  subjectUid:'admin-target',subjectRole:'admin',subjectAccessLevel:'admin',action:'lost-factor-recovery',
  status:'pending',version:1,oldFactorUid:'old-factor',newFactor:{uid:'new-factor',factorId:'totp'},
  beforeFactors:before,approverUids:['admin-1','admin-2'],createdBy:'admin-1',createdAt:clock,expiresAt:clock+900,
  attempts:1,maxAttempts:5,revokeRequired:true,result:null};
const wrapper={schemaVersion:'P9_FACTOR_TRANSACTION_V1',operation:op,stage:'mechanism-required',
  confirmedFactors:before,claimedAttempts:0};
const denied=error=>error?.code==='permission-denied'&&error.message==='Privileged factor recovery access denied.';
class FakeDb{
  constructor(rows={}){this.rows=new Map(Object.entries(rows).map(([k,v])=>[k,clone(v)]));this.queue=Promise.resolve();
    this.throwAfterCommit=false;this.beforeCallback=null;}
  collection(name){return{doc:id=>({path:name+'/'+id,get:async()=>({exists:this.rows.has(name+'/'+id),
    data:()=>clone(this.rows.get(name+'/'+id))})})};}
  async runTransaction(callback){const run=this.queue.then(async()=>{const work=new Map([...this.rows].map(([k,v])=>[k,clone(v)]));
    if(this.beforeCallback){const hook=this.beforeCallback;this.beforeCallback=null;hook();}
    const tx={get:async ref=>({exists:work.has(ref.path),data:()=>clone(work.get(ref.path))}),
      create:(ref,value)=>{if(work.has(ref.path))throw Error('collision');work.set(ref.path,clone(value));},
      update:(ref,value)=>{if(!work.has(ref.path))throw Error('missing');work.set(ref.path,{...work.get(ref.path),...clone(value)});},
      set:(ref,value)=>work.set(ref.path,clone(value))};const result=await callback(tx);this.rows=work;
    if(this.throwAfterCommit){this.throwAfterCommit=false;throw Error('ambiguous');}return result;});
    this.queue=run.catch(()=>{});return run;}
}
function env(){clock=2_300_000_000;const db=new FakeDb({['privilegedFactorOperations/'+operationId]:wrapper});
  let random=1;const key=new Uint8Array(32).fill(77);
  const controls={activeAdvance:0,keyAdvance:0,keyReads:[],activeKeyId:'pepper-a',returnedKeyId:null};
  const store=createPrivilegedFactorRecoveryAccessStore({db,pepperStore:{getActive:async()=>{clock+=controls.activeAdvance;
    return{keyId:controls.activeKeyId,key};},getById:async id=>{controls.keyReads.push(id);clock+=controls.keyAdvance;
      return{keyId:controls.returnedKeyId??id,key};}},randomBytes:length=>new Uint8Array(length).fill(random++),now:()=>clock});
  return{db,store,controls};}
const rotate={subjectUid:'admin-target',action:'rotate-recovery-codes',limit:3,windowSeconds:3600};
const issue={operationId,subjectUid:'admin-target',action:'lost-factor-recovery',actorUid:'admin-1'};

test('persistent subject limiter allows exactly three concurrent calls and resets after one hour',async()=>{
  const {store}=env();const results=await Promise.all([1,2,3,4,5].map(()=>store.consume(rotate).catch(error=>error)));
  assert.equal(results.filter(value=>value.allowed).length,3);
  assert.equal(results.filter(value=>value.allowed===false).length,2);
  clock+=3600;assert.deepEqual(await store.consume(rotate),{allowed:true,remaining:2,resetAt:clock+3600});
});

test('limiter uses transaction-decision time when a window crosses reset',async()=>{
  const {db,store}=env();await store.consume(rotate);clock+=3599;db.beforeCallback=()=>{clock+=1;};
  assert.deepEqual(await store.consume(rotate),{allowed:true,remaining:2,resetAt:clock+3600});
});

test('capability stores only a pepper verifier and verifies the exact current generation',async()=>{
  const {db,store}=env(),created=await store.issueCapability(issue);
  assert.equal(created.generation,1);assert.match(created.capability,/^P9C1-[A-Za-z0-9_-]{22}-[A-Za-z0-9_-]{43}$/);
  const serialized=JSON.stringify([...db.rows.values()]);assert.equal(serialized.includes(created.capability),false);
  assert.equal(serialized.includes(created.capability.split('-').at(-1)),false);
  const verified=await store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:created.capability});assert.equal(verified.generation,1);
  assert.equal(verified.capability.operationId,operationId);
});

test('lost creation response is recovered only by cooldown replacement and old secret denial',async()=>{
  const {db,store}=env();db.throwAfterCommit=true;await assert.rejects(store.issueCapability(issue),denied);
  const firstBinding=db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId);
  const firstId=firstBinding.currentCapabilityId;
  await assert.rejects(store.issueCapability(issue),denied);clock+=15;
  const replacement=await store.issueCapability(issue);assert.equal(replacement.generation,2);
  const old=db.rows.get('privilegedFactorRecoveryCapabilities/'+firstId);
  assert.equal(old.state,'revoked');assert.equal(old.replacedByCapabilityId,replacement.capability.split('-')[1]);
  const available=[...db.rows.values()].filter(value=>value?.schemaVersion==='P9_RECOVERY_CAPABILITY_RECORD_V1'
    &&value.state==='available');assert.equal(available.length,1);
});

test('simultaneous replacements leave one current capability and deny the other',async()=>{
  const {db,store}=env();await store.issueCapability(issue);clock+=15;
  const results=await Promise.all([store.issueCapability(issue).catch(error=>error),
    store.issueCapability(issue).catch(error=>error)]);
  assert.equal(results.filter(value=>value.capability).length,1);assert.equal(results.filter(denied).length,1);
  const binding=db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId);
  assert.equal(binding.generation,2);
  assert.equal([...db.rows.values()].filter(value=>value?.schemaVersion==='P9_RECOVERY_CAPABILITY_RECORD_V1'
    &&value.state==='available').length,1);
});

test('claimed or consumed current capabilities can never be replaced',async()=>{
  for(const state of ['claimed','consumed']){const {db,store}=env();await store.issueCapability(issue);const binding=
    db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId),row=
    db.rows.get('privilegedFactorRecoveryCapabilities/'+binding.currentCapabilityId);
    row.state=state;row.consumedAt=clock;clock+=15;await assert.rejects(store.issueCapability(issue),denied);
    assert.equal(db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId).generation,1);}
});

test('the exact consumed capability remains verifiable only for persisted singleton replay',async()=>{
  const {db,store}=env(),created=await store.issueCapability(issue),id=created.capability.split('-')[1],
    row=db.rows.get('privilegedFactorRecoveryCapabilities/'+id);row.state='consumed';row.consumedAt=clock;
  const verified=await store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:created.capability});assert.equal(verified.capability.state,'consumed');assert.equal(verified.capability.consumedAt,clock);
  await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:created.capability.slice(0,-1)+'A'}),denied);
});

test('repeated ambiguous responses leave exactly one valid latest capability',async()=>{
  const {db,store}=env();for(let generation=1;generation<=3;generation++){db.throwAfterCommit=true;
    await assert.rejects(store.issueCapability(issue),denied);if(generation<3)clock+=15;}
  const binding=db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId);assert.equal(binding.generation,3);
  assert.equal([...db.rows.values()].filter(value=>value?.schemaVersion==='P9_RECOVERY_CAPABILITY_RECORD_V1'
    &&value.state==='available').length,1);
});

test('wrong authority handle binding and malformed records fail closed',async()=>{
  const {db,store}=env(),created=await store.issueCapability(issue);
  await assert.rejects(store.issueCapability({...issue,actorUid:'outsider'}),denied);
  await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:created.capability.slice(0,-1)+'A'}),denied);
  db.rows.get('privilegedFactorRecoveryCapabilityBindings/'+operationId).generation=2;
  await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
    capability:created.capability}),denied);
});

test('pepper selector is anchored before secret lookup and returned identity must match',async()=>{
  for(const selector of ['../pepper-a','pepper-a/other','pepper$a',' pepper-a','pepper.a','bad\\nkey','A'.repeat(65)]){
    const {db,store,controls}=env(),created=await store.issueCapability(issue);
    const id=created.capability.split('-')[1];db.rows.get('privilegedFactorRecoveryCapabilities/'+id).pepperKeyId=selector;
    await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
      capability:created.capability}),denied);assert.deepEqual(controls.keyReads,[]);
  }
  for(const selector of ['A','A'.repeat(64)]){const {store,controls}=env();controls.activeKeyId=selector;
    const created=await store.issueCapability(issue);assert.equal((await store.verifyCapability({operationId,
      subjectUid:'admin-target',action:'lost-factor-recovery',capability:created.capability})).generation,1);}
  {const {store,controls}=env(),created=await store.issueCapability(issue);controls.returnedKeyId='different';
    await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
      capability:created.capability}),denied);}
});

test('operation and capability expiry use time after asynchronous pepper access',async()=>{
  {const {db,store,controls}=env();controls.activeAdvance=901;await assert.rejects(store.issueCapability(issue),denied);
    assert.equal(db.rows.has('privilegedFactorRecoveryCapabilityBindings/'+operationId),false);}
  {const {store,controls}=env(),created=await store.issueCapability(issue);controls.keyAdvance=301;
    await assert.rejects(store.verifyCapability({operationId,subjectUid:'admin-target',action:'lost-factor-recovery',
      capability:created.capability}),denied);}
});

test('access primitives remain local unwired named-document code',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-access-store.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-access-store|createPrivilegedFactorRecoveryAccessStore/);
  assert.doesNotMatch(source,/onCall|onRequest|firebase-admin|firebase-functions|process\.env|defineSecret|console\.|logger\.|\.where\(|\.list/i);
  assert.match(source,/timingSafeEqual/);
});
