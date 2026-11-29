import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
const require=createRequire(import.meta.url);
const {PEPPER_SCHEMA,createPrivilegedFactorRecoveryPepperStore}=require(
  '../functions/privileged-factor-recovery-pepper-store');
const denied=e=>e?.code==='permission-denied'&&e.message==='Privileged factor recovery pepper denied.';
const value=byte=>Buffer.alloc(32,byte).toString('base64url');
function setup(overrides={}){const calls=[],controls={fail:false},config={activeKeyId:'pepper-b',keyIds:['pepper-a','pepper-b']},
  readSecret=async id=>{calls.push(id);if(controls.fail)throw Error('private secret detail');
    return{schemaVersion:PEPPER_SCHEMA,keyId:id,value:value(id==='pepper-a'?1:2)};};
  const store=createPrivilegedFactorRecoveryPepperStore({config,readSecret,...overrides});return{store,calls,controls,config};}

test('active and historical reads are selector-bound cached and defensively copied',async()=>{
  const env=setup(),active=await env.store.getActive(),historical=await env.store.getById('pepper-a');
  assert.equal(active.keyId,'pepper-b');assert.equal(historical.keyId,'pepper-a');assert.deepEqual(env.calls,['pepper-b','pepper-a']);
  active.key[0]=99;historical.key[0]=98;assert.equal((await env.store.getActive()).key[0],2);
  assert.equal((await env.store.getById('pepper-a')).key[0],1);assert.deepEqual(env.calls,['pepper-b','pepper-a']);
});

test('concurrent reads single-flight by key and failed reads retry without caching',async()=>{
  let release,calls=0;const readSecret=async id=>{calls++;await new Promise(resolve=>{release=resolve;});
    return{schemaVersion:PEPPER_SCHEMA,keyId:id,value:value(3)};},store=createPrivilegedFactorRecoveryPepperStore({
      config:{activeKeyId:'pepper-a',keyIds:['pepper-a']},readSecret});
  const first=store.getActive(),second=store.getById('pepper-a');await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls,1);release();const [a,b]=await Promise.all([first,second]);a.key[0]=77;assert.equal(b.key[0],3);
  let attempts=0;const retry=createPrivilegedFactorRecoveryPepperStore({config:{activeKeyId:'pepper-a',keyIds:['pepper-a']},
    readSecret:async id=>{attempts++;if(attempts===1)throw Error('secret');return{schemaVersion:PEPPER_SCHEMA,keyId:id,value:value(4)};}});
  await assert.rejects(retry.getActive(),denied);assert.equal((await retry.getActive()).key[0],4);assert.equal(attempts,2);
  let failCalls=0,failRelease;const concurrentFailure=createPrivilegedFactorRecoveryPepperStore({
    config:{activeKeyId:'pepper-a',keyIds:['pepper-a']},readSecret:async()=>{failCalls++;
      await new Promise(resolve=>{failRelease=resolve;});throw Error('private');}}),failureA=concurrentFailure.getActive(),
    failureB=concurrentFailure.getById('pepper-a');await new Promise(resolve=>setImmediate(resolve));assert.equal(failCalls,1);
  failRelease();await assert.rejects(failureA,denied);await assert.rejects(failureB,denied);
});

test('configuration is exact bounded sorted unique immutable and validated before reads',async()=>{
  const bad=[{}, {activeKeyId:'pepper-a',keyIds:[],extra:true},{activeKeyId:'pepper-a',keyIds:[]},
    {activeKeyId:'pepper-a',keyIds:['pepper-b']},{activeKeyId:'pepper-a',keyIds:['pepper-b','pepper-a']},
    {activeKeyId:'pepper-a',keyIds:['pepper-a','pepper-a']},{activeKeyId:'bad/key',keyIds:['bad/key']},
    {activeKeyId:'a',keyIds:Array.from({length:9},(_,i)=>String.fromCharCode(97+i))}];
  for(const config of bad)assert.throws(()=>createPrivilegedFactorRecoveryPepperStore({config,readSecret:async()=>{}}),denied);
  const env=setup();env.config.activeKeyId='pepper-a';env.config.keyIds.splice(0,2,'changed');
  const left=await env.store.getActive(),right=await env.store.getActive();assert.equal(left.keyId,'pepper-b');
  assert.notEqual(left,right);assert.notEqual(left.key,right.key);
  await assert.rejects(env.store.getById('../secret'),denied);await assert.rejects(env.store.getById('unknown'),denied);
  await assert.rejects(env.store.getById('Pepper-b'),denied);
  assert.deepEqual(env.calls,['pepper-b']);
});

test('reader envelope and canonical nonzero 32-byte material are exact and private failures are fixed',async()=>{
  const cases=[
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:value(1),extra:true}),
    ()=>({schemaVersion:'wrong',keyId:'pepper-a',value:value(1)}),
    ()=>({schemaVersion:PEPPER_SCHEMA,value:value(1)}),
    ()=>({schemaVersion:PEPPER_SCHEMA,keyId:'pepper-b',value:value(1)}),
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:'A'.repeat(42)}),
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:'='.repeat(43)}),
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:`${value(1)}=`}),
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:'+'.repeat(43)}),
    id=>({schemaVersion:PEPPER_SCHEMA,keyId:id,value:Buffer.alloc(32).toString('base64url')})
  ];
  for(const make of cases){const store=createPrivilegedFactorRecoveryPepperStore({config:{activeKeyId:'pepper-a',
    keyIds:['pepper-a']},readSecret:async id=>make(id)});await assert.rejects(store.getActive(),denied);}
  const env=setup();env.controls.fail=true;await assert.rejects(env.store.getActive(),denied);
});

test('new active configuration retains allowlisted history and removal rejects before I/O',async()=>{
  const calls=[],readSecret=async id=>{calls.push(id);return{schemaVersion:PEPPER_SCHEMA,keyId:id,
    value:value(id==='pepper-old'?5:6)};},rotated=createPrivilegedFactorRecoveryPepperStore({
      config:{activeKeyId:'pepper-new',keyIds:['pepper-new','pepper-old']},readSecret});
  assert.equal((await rotated.getActive()).key[0],6);assert.equal((await rotated.getById('pepper-old')).key[0],5);
  const removed=createPrivilegedFactorRecoveryPepperStore({config:{activeKeyId:'pepper-new',keyIds:['pepper-new']},readSecret});
  const before=calls.length;await assert.rejects(removed.getById('pepper-old'),denied);assert.equal(calls.length,before);
});

test('pepper store remains local unwired with no platform secret source or side effect surface',()=>{
  const source=fs.readFileSync(new URL('../functions/privileged-factor-recovery-pepper-store.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(index,/privileged-factor-recovery-pepper-store|createPrivilegedFactorRecoveryPepperStore/);
  assert.doesNotMatch(source,/process\.env|defineSecret|secretmanager|firebase-admin|firebase-functions|onCall|onRequest|console\.|logger\.|require\(['"](?:fs|https?|net)|\.where\(|\.list|randomBytes/i);
});
