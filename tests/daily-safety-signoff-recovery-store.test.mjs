import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/daily-safety-signoff-recovery-store.js',import.meta.url),'utf8');
const create=new Function(source.replace('export function createDailySafetySignoffRecoveryStore','function createDailySafetySignoffRecoveryStore')+';return createDailySafetySignoffRecoveryStore;')();
const context={actorUid:'actor-1',projectId:'project-1',revisionId:'r_'+'1'.repeat(64),expectedRevisionFingerprint:'2'.repeat(64)};
const completion={projectId:context.projectId,revisionId:context.revisionId,expectedRevisionFingerprint:context.expectedRevisionFingerprint,
  correlationId:'correlation-001',idempotencyKey:'operation-key-001'};
const signature={...completion,slotId:'attendee:0',signature:'PRIVATE SIGNATURE CONTENT',confirmed:true};
function fixture(){const values=new Map([['unrelated','keep']]);let writes=0;const storage={getItem:key=>values.get(key)??null,setItem:(key,value)=>{writes++;values.set(key,value);}};
  return {values,storage,store:create({storage}),writes:()=>writes,key:()=>[...values.keys()].find(k=>k!=='unrelated')};}
test('reload reads only bounded descriptor, never signature or credentials, preserving unrelated records',()=>{
  const f=fixture();assert.equal(f.store.read(context,'signature'),null);
  const d=f.store.reserve(context,'signature',signature);assert.ok(Object.isFrozen(d));
  assert.deepEqual(Object.keys(d),['schemaVersion','kind','actorUid','projectId','revisionId','expectedRevisionFingerprint','correlationId','idempotencyKey','slotId']);
  const fresh=create({storage:f.storage});assert.deepEqual(fresh.read(context,'signature'),d);
  assert.equal(f.values.get('unrelated'),'keep');assert.equal(f.writes(),1);
  assert.doesNotMatch(f.values.get(f.key()),/PRIVATE SIGNATURE|confirmed|token|role/);
  assert.equal(f.store.read(context,'completion'),null);const done=f.store.reserve(context,'completion',completion);
  assert.equal(Object.hasOwn(done,'slotId'),false);assert.equal(f.values.size,3);
});
test('existing descriptors cannot be overwritten even with same request or replacement keys',()=>{
  const f=fixture(),first=f.store.reserve(context,'signature',signature);
  for(const r of [signature,{...signature,idempotencyKey:'different-key-001'}])assert.throws(()=>f.store.reserve(context,'signature',r),/UNAVAILABLE/);
  assert.equal(f.writes(),1);assert.deepEqual(f.store.read(context,'signature'),first);
});
test('actor project revision and kind namespace isolate reads; copied or stale descriptors fail closed',()=>{
  const f=fixture();f.store.reserve(context,'signature',signature);const raw=f.values.get(f.key());
  for(const patch of [{actorUid:'other-actor'},{projectId:'other-project'},{revisionId:'r_'+'3'.repeat(64)}]){
    assert.equal(f.store.read({...context,...patch},'signature'),null);
    const hostile=create({storage:{getItem:()=>raw,setItem:()=>{}}});assert.throws(()=>hostile.read({...context,...patch},'signature'),/UNAVAILABLE/);
  }
  assert.throws(()=>f.store.read({...context,expectedRevisionFingerprint:'4'.repeat(64)},'signature'),/UNAVAILABLE/);
  const hostile=create({storage:{getItem:()=>raw,setItem:()=>{}}});assert.throws(()=>hostile.read(context,'completion'),/UNAVAILABLE/);
  for(const patch of [{projectId:'other-project'},{revisionId:'r_'+'3'.repeat(64)},{expectedRevisionFingerprint:'4'.repeat(64)}])
    assert.throws(()=>fixture().store.reserve(context,'signature',{...signature,...patch}),/UNAVAILABLE/);
});
test('storage failures and changed readback prevent dispatch authorization without deleting evidence',()=>{
  for(const mode of ['read','write','missing','changed']){
    let raw=null,sets=0;const store=create({storage:{getItem:()=>{if(mode==='read')throw Error('private');return raw;},setItem:(_k,v)=>{
      sets++;if(mode==='write')throw Error('private');raw=mode==='missing'?null:mode==='changed'?v.replace('correlation-001','correlation-002'):v;}}});
    assert.throws(()=>store.reserve(context,'signature',signature),/DAILY_SIGNOFF_RECOVERY_STORE_UNAVAILABLE/);
    assert.equal(sets,mode==='read'?0:1);
  }
});
test('malformed, excessive, extra and invalid descriptor content is not absence',()=>{
  const f=fixture();const d=f.store.reserve(context,'signature',signature);
  for(const raw of ['', '{', 'x'.repeat(4097),JSON.stringify({...d,signature:'secret'}),JSON.stringify({...d,actorUid:'other'}),
    JSON.stringify({...d,slotId:'attendee:1000'}),JSON.stringify({...d,correlationId:'short'}),JSON.stringify({...d,schemaVersion:'other'})]){
    f.values.set(f.key(),raw);assert.throws(()=>f.store.read(context,'signature'),/UNAVAILABLE/);
  }
});
test('invalid prototype/accessor/context/request and reentrant storage cannot create a descriptor',()=>{
  let getterCalls=0;const accessor={...signature};Object.defineProperty(accessor,'signature',{enumerable:true,get(){getterCalls++;return 'secret';}});
  for(const value of [accessor,{...signature,role:'admin'},Object.assign(Object.create({}),signature),{...signature,confirmed:false},{...signature,signature:''}])
    assert.throws(()=>fixture().store.reserve(context,'signature',value),/UNAVAILABLE/);
  assert.equal(getterCalls,0);
  for(const c of [{...context,actorUid:'bad/id'},{...context,projectId:'bad\n'},{...context,token:'secret'}])assert.throws(()=>fixture().store.read(c,'signature'),/UNAVAILABLE/);
  assert.throws(()=>fixture().store.read(context,'other'),/UNAVAILABLE/);
  const f=fixture();let reentered=false;const get=f.storage.getItem;
  // Methods are captured once; create a fresh store to exercise hostile ports.
  f.storage.getItem=key=>{if(!reentered){reentered=true;assert.throws(()=>nested.read(context,'signature'),/UNAVAILABLE/);}return get(key);};
  const nested=create({storage:f.storage});nested.reserve(context,'signature',signature);assert.equal(f.writes(),1);
});
