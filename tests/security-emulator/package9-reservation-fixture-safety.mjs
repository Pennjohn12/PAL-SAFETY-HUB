import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {createTransactionBoundary} from './package9-recovery-delivery-fixture-safety.mjs';

const HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
function kind(path){const [collection,id,...extra]=String(path).split('/');
  if(extra.length)throw Error('P9 reservation unreviewed fixture path.');
  if(collection==='staffSetupProvenance'&&HEX.test(id))return {kind:'operation',id};
  if(collection==='staffSetupEmailClaims'&&/^hmacv1_[a-f0-9]{64}$/.test(id))
    return {kind:'email',id};
  if(collection==='staffSetupUidClaims'&&UID.test(id))return {kind:'uid',id};
  if(collection==='staffSetupAudit'&&/^[a-f0-9]{64}_1$/.test(id))return {kind:'audit',id};
  throw Error('P9 reservation unreviewed fixture path.');
}
function owns(path,value){if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const info=kind(path);
  if(info.kind==='operation')return value.operationId===info.id&&UID.test(value.targetUid);
  if(info.kind==='email')return `hmacv1_${value.digest}`===info.id&&HEX.test(value.operationId)
    &&UID.test(value.targetUid);
  if(info.kind==='uid')return value.targetUid===info.id&&HEX.test(value.operationId);
  return value.eventId===info.id&&value.operationId===info.id.slice(0,64);
}

export function createReservationFixtureBoundary(db,{firstWave=1,beforeNative,afterRead}={}){
  if(!Number.isSafeInteger(firstWave)||firstWave<1||firstWave>2)throw Error('P9 bad wave.');
  const refs=new Map(),preflighted=new Set(),committed=new Map();
  const {wrapped,fault}=createTransactionBoundary(db,committed);
  let starts=0,releaseWave;const wave=new Promise(resolve=>{releaseWave=resolve;});
  let hookRan=false,unsafe=false;
  const firestore=Object.freeze({
    collection:name=>({doc:id=>{const ref=db.collection(name).doc(id);
      if(ref.path==='staffSetupConfig/emailClaimHmacV1')return ref;kind(ref.path);
      refs.set(ref.path,ref);return ref;}}),
    runTransaction:async callback=>{
      const pending=[...refs.values()].filter(ref=>!preflighted.has(ref.path));
      const snapshots=await Promise.all(pending.map(ref=>ref.get()));
      if(snapshots.some(snapshot=>snapshot.exists))throw Error('P9 reservation fixture collision.');
      pending.forEach(ref=>preflighted.add(ref.path));
      starts++;
      if(starts<=firstWave){
        if(starts===firstWave){
          if(beforeNative&&!hookRan){hookRan=true;await beforeNative(api);}
          releaseWave();
        }
        await wave;
      }
      try{return await wrapped.runTransaction(async tx=>callback(Object.freeze({...tx,
        get:async ref=>{const snapshot=await tx.get(ref);
          if(afterRead)await afterRead(ref.path);return snapshot;}})));}
      catch(error){if(error?.uncertain===true)unsafe=true;throw error;}
    }
  });
  async function seedOwned(path,value){
    const ref=refs.get(path);if(!ref||!preflighted.has(path)||!owns(path,value))
      throw Error('P9 reservation seed refused.');
    await db.runTransaction(async tx=>{if((await tx.get(ref)).exists)throw Error('collision');
      tx.create(ref,value);});committed.set(path,structuredClone(value));
  }
  async function deleteOwned(path){
    const ref=refs.get(path),expected=committed.get(path);
    if(!ref||!expected||!owns(path,expected))throw Error('P9 reservation delete refused.');
    await db.runTransaction(async tx=>{const current=await tx.get(ref);
      if(!current.exists||!isDeepStrictEqual(current.data(),expected)||!owns(path,current.data()))
        throw Error('P9 reservation delete drift.');tx.delete(ref);});committed.delete(path);
  }
  async function cleanup(){
    if(unsafe)throw Error('P9 reservation uncertain cleanup refused.');
    for(const [path,ref] of refs){
      const snapshot=await ref.get();if(!snapshot.exists)continue;
      const expected=committed.get(path);
      if(!expected||!isDeepStrictEqual(snapshot.data(),expected)||!owns(path,snapshot.data()))
        throw Error('P9 reservation ownership mismatch.');
      await db.runTransaction(async tx=>{const current=await tx.get(ref);
        if(!current.exists||!isDeepStrictEqual(current.data(),expected)
          ||!owns(path,current.data()))throw Error('P9 reservation cleanup drift.');
        tx.delete(ref);});committed.delete(path);
    }
    const after=await Promise.all([...refs.values()].map(ref=>ref.get()));
    assert.ok(after.every(snapshot=>!snapshot.exists),'P9 reservation exact absence');
  }
  const api=Object.freeze({firestore,fault,committed,seedOwned,deleteOwned,cleanup,
    paths:()=>Object.freeze([...refs.keys()]),
    pathFor:value=>[...refs.keys()].find(path=>kind(path).kind===value)||null,
    allPreflighted:()=>[...refs.keys()].every(path=>preflighted.has(path))});
  return api;
}

export async function createOwnedReservationConfig(db,ref,value){
  const first=await ref.get();if(first.exists)throw Error('P9 config collision; no cleanup.');
  await db.runTransaction(async tx=>{if((await tx.get(ref)).exists)throw Error('P9 config collision.');
    tx.create(ref,value);});
  return async()=>{
    const current=await ref.get();if(!current.exists||!isDeepStrictEqual(current.data(),value))
      throw Error('P9 config ownership mismatch.');
    await db.runTransaction(async tx=>{const fresh=await tx.get(ref);
      if(!fresh.exists||!isDeepStrictEqual(fresh.data(),value))throw Error('P9 config cleanup drift.');
      tx.delete(ref);});assert.equal((await ref.get()).exists,false);
  };
}

export async function finalizeReservationSuite({uncertain,cleanupConfig,closeApp}={}){
  if(typeof uncertain!=='boolean'||typeof closeApp!=='function'
    ||cleanupConfig!==undefined&&typeof cleanupConfig!=='function')
    throw Error('P9 reservation finalizer inputs denied.');
  // An unsettled transaction may still reference every fixture row, including
  // the shared key configuration. Only child/process teardown is then allowed.
  try{if(!uncertain&&cleanupConfig)await cleanupConfig();}
  finally{await closeApp();}
}
