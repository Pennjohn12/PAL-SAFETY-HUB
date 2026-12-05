import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createSmsBrowserCoordination } from '../assets/js/sms-browser-coordination.js';

const digestHex = async value => createHash('sha256').update(value).digest('hex');
const ownership = Object.freeze({ actorUid:'office-1', feature:'orientation-only', intakeId:'intake_123456', ownershipKey:'office-1|orientation-only|intake_123456' });
function fakeLocks() { const held = new Map(); return { held, request: async (name, options, callback) => { if (held.has(name)) throw new Error('busy'); held.set(name, true); try { return await callback({ name, mode: options.mode }); } finally { held.delete(name); } } }; }
function queuedLocks() {
  const held = new Map(); const queues = new Map();
  const pump = name => {
    const queue = queues.get(name); if (!queue || held.has(name) || queue.length === 0) return;
    const item = queue.shift(); held.set(name, true);
    Promise.resolve().then(() => item.callback({ name, mode: item.options.mode })).then(item.resolve, item.reject).finally(() => {
      held.delete(name); pump(name);
    });
  };
  return { held, request: (name, options, callback) => new Promise((resolve, reject) => { const queue = queues.get(name) ?? []; queue.push({ options, callback, resolve, reject }); queues.set(name, queue); pump(name); }) };
}
function provider({ locks=fakeLocks(), token='lease_token_12345678901234567890', tokens }={}) { let index=0; return { locks, coordination:createSmsBrowserCoordination({ locks, digestHex, createLeaseToken:()=>tokens ? tokens[index++] : token }) }; }

test('provider binds exact ownership and returns one bounded lease', async () => { const e=provider(); const pending=e.coordination.acquire(ownership); await new Promise(resolve=>setImmediate(resolve)); assert.equal(e.locks.held.size,1); await e.coordination.release({...ownership,leaseToken:'lease_token_12345678901234567890'}); const lease=await pending; assert.deepEqual(lease,{granted:true,leaseToken:'lease_token_12345678901234567890'}); });
test('invalid ownership/options/token dependencies fail closed', async () => { const e=provider(); await assert.rejects(e.coordination.acquire({...ownership,actorUid:'bad actor'}),/ownership/); await assert.rejects(e.coordination.acquire(ownership,{signal:{}}),/options/); const bad=provider({token:'short'}); await assert.rejects(bad.coordination.acquire(ownership),/lease/); });
test('malformed signal shape and throwing accessors fail before lock request', async () => {
  let requested = false; const locks={request:async()=>{requested=true;}};
  const cases = [
    { signal:{ aborted:false, addEventListener:()=>{} } },
    { signal:{ aborted:1, addEventListener:()=>{}, removeEventListener:()=>{} } },
    { signal:{ get aborted(){ throw new Error('secret'); }, addEventListener:()=>{}, removeEventListener:()=>{} } },
    { signal:{ get addEventListener(){ throw new Error('secret'); }, removeEventListener:()=>{}, aborted:false } },
    { signal:{ addEventListener:()=>{}, get removeEventListener(){ throw new Error('secret'); }, aborted:false } }
  ];
  for (const options of cases) await assert.rejects(provider({locks}).coordination.acquire(ownership, options),/options/);
  assert.equal(requested,false);
});
test('queued providers wait for the exact lock while distinct intents remain independent', async () => { const locks=queuedLocks(), one=provider({locks}), two=provider({locks,tokens:['lease_token_22345678901234567890']}), other={...ownership,intakeId:'intake_654321',ownershipKey:'office-1|orientation-only|intake_654321'}, three=provider({locks,tokens:['lease_token_32345678901234567890']}); const first=one.coordination.acquire(ownership); await new Promise(resolve=>setImmediate(resolve)); const waiting=two.coordination.acquire(ownership); const second=three.coordination.acquire(other); await new Promise(resolve=>setImmediate(resolve)); assert.equal(locks.held.size,2); await one.coordination.release({...ownership,leaseToken:'lease_token_12345678901234567890'}); await first; const waited=await waiting; await two.coordination.release({...ownership,leaseToken:waited.leaseToken}); const otherLease=await second; await three.coordination.release({...other,leaseToken:otherLease.leaseToken}); });
test('cancellation before acquisition is fixed and does not retain a lease', async () => { const controller=new AbortController(); controller.abort(); const e=provider(); await assert.rejects(e.coordination.acquire(ownership,{signal:controller.signal}),/cancelled/); assert.equal(e.locks.held.size,0); });
test('request callback failure is sanitized', async () => { const locks={request:async()=>{throw new Error('secret path');}}; const e=provider({locks}); await assert.rejects(e.coordination.acquire(ownership),/unavailable/); });
test('lease release rejects malformed or double release without raw errors', async () => { const e=provider(); await assert.rejects(e.coordination.release(ownership),/lease/); const pending=e.coordination.acquire(ownership); await new Promise(resolve=>setImmediate(resolve)); await e.coordination.release({...ownership,leaseToken:'lease_token_12345678901234567890'}); await pending; await assert.rejects(e.coordination.release({...ownership,leaseToken:'lease_token_12345678901234567890'}),/lease/); });
test('dependency hashing failure is fixed and no lock is requested', async () => { let called=false; const locks={request:async()=>{called=true;}}; const c=createSmsBrowserCoordination({locks,digestHex:async()=>{throw new Error('secret');},createLeaseToken:()=> 'lease_token_12345678901234567890'}); await assert.rejects(c.acquire(ownership),/unavailable/); assert.equal(called,false); });
test('abort listeners are removed after release and post-grant abort cannot release', async () => {
  const listeners = new Map();
  const signal = { aborted:false, addEventListener:(name, fn)=>listeners.set(name, fn), removeEventListener:(name, fn)=>{ if (listeners.get(name) === fn) listeners.delete(name); } };
  const e = provider({ tokens:['lease_token_42345678901234567890','lease_token_52345678901234567890'] });
  const pending = e.coordination.acquire(ownership, { signal });
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(listeners.size, 0);
  await e.coordination.release({...ownership,leaseToken:'lease_token_42345678901234567890'});
  await pending;
  assert.equal(listeners.size, 0);
  const controller = new AbortController(); const queued = queuedLocks();
  const firstProvider = provider({ locks:queued, tokens:['lease_token_62345678901234567890'] });
  const secondProvider = provider({ locks:queued, tokens:['lease_token_72345678901234567890'] });
  const first = firstProvider.coordination.acquire(ownership); await new Promise(resolve=>setImmediate(resolve));
  const second = secondProvider.coordination.acquire(ownership, { signal:controller.signal }); await new Promise(resolve=>setImmediate(resolve));
  controller.abort(); await assert.rejects(second,/cancelled/); await firstProvider.coordination.release({...ownership,leaseToken:'lease_token_62345678901234567890'}); await first;
});

test('wrong lock name or mode fails closed', async () => {
  for (const lock of [{ name:'wrong', mode:'exclusive' }, { name:`pal.sms.coordination.v1.${await digestHex(ownership.ownershipKey)}`, mode:'shared' }, null]) {
    const locks={ request:async (name, options, callback)=>callback(lock) }; const e=provider({locks,tokens:['lease_token_82345678901234567890']}); await assert.rejects(e.coordination.acquire(ownership),/unavailable/);
  }
});

test('abort-listener cleanup failures are fixed', async () => {
  const signal = { aborted:false, addEventListener:()=>{}, removeEventListener:()=>{ throw new Error('secret cleanup'); } };
  const locks={ request:async (name, options, callback)=>callback({name,mode:'exclusive'}) };
  const e=provider({locks,tokens:['lease_token_b2345678901234567890']}); await assert.rejects(e.coordination.acquire(ownership,{signal}),/unavailable/);
});

test('abort after grant does not release the active lease', async () => {
  const locks=queuedLocks(); const controller=new AbortController(); const one=provider({locks,tokens:['lease_token_92345678901234567890']}); const two=provider({locks,tokens:['lease_token_a2345678901234567890']});
  const first=await one.coordination.acquire(ownership,{signal:controller.signal}); controller.abort(); let granted=false;
  const waiting=two.coordination.acquire(ownership).then(value=>{ granted=true; return value; }); await new Promise(resolve=>setImmediate(resolve)); assert.equal(granted,false);
  await one.coordination.release({...ownership,leaseToken:first.leaseToken}); const second=await waiting; assert.equal(granted,true); await two.coordination.release({...ownership,leaseToken:second.leaseToken});
});

test('lease tokens cannot be reused by one provider', async () => {
  const locks=queuedLocks(); const e=provider({locks}); const first=e.coordination.acquire(ownership); await new Promise(resolve=>setImmediate(resolve)); await e.coordination.release({...ownership,leaseToken:'lease_token_12345678901234567890'}); await first; await assert.rejects(e.coordination.acquire(ownership),/lease/);
});
