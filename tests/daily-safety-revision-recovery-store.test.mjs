import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const source=fs.readFileSync(new URL('../assets/js/daily-safety-revision-recovery-store.js',import.meta.url),'utf8');
const {createDailySafetyRevisionRecoveryStore:create}=new Function(source.replace(/export (const|function) /g,'$1 ')+';return {createDailySafetyRevisionRecoveryStore};')();
const context={actorUid:'user-1',projectId:'project-1',parentId:'original-1'};
const descriptor={schemaVersion:'daily-safety-revision-pending-v1',...context,expectedParentFingerprint:'a'.repeat(64),correlationId:'correlation-0001',idempotencyKey:'idempotency-0001'};
function harness(){const values=new Map();const storage={getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v)};return {values,storage};}
test('descriptor stores only seven whitelisted fields, exact readback and no deletion',()=>{
  const h=harness(),s=create({storage:h.storage});assert.equal(s.read(context),null);s.reserve(context,descriptor);
  assert.deepEqual(s.read(context),descriptor);assert.equal(h.values.size,1);const raw=[...h.values.values()][0];assert.ok(Buffer.byteLength(raw)<=4096);
  assert.deepEqual(Object.keys(JSON.parse(raw)),Object.keys(descriptor));assert.deepEqual(Object.keys(s),['read','reserve']);
});
test('uncertain existing descriptor cannot be replaced even by same operation',()=>{
  const h=harness(),s=create({storage:h.storage});s.reserve(context,descriptor);const before=[...h.values];
  assert.throws(()=>s.reserve(context,descriptor));assert.throws(()=>s.reserve(context,{...descriptor,idempotencyKey:'another-key-0001'}));assert.deepEqual([...h.values],before);
});
test('actor project and original isolate lookups; copied mismatched descriptor fails closed',()=>{
  const h=harness(),s=create({storage:h.storage});s.reserve(context,descriptor);
  for(const c of [{...context,actorUid:'other'},{...context,projectId:'other'},{...context,parentId:'other'}])assert.equal(s.read(c),null);
  const key=[...h.values.keys()][0];h.values.set(key,JSON.stringify({...descriptor,actorUid:'other'}));assert.throws(()=>s.read(context));
});
test('extra content, accessor descriptors, malformed and oversized stored bytes fail closed',()=>{
  const h=harness(),s=create({storage:h.storage});assert.throws(()=>s.reserve(context,{...descriptor,changes:{notes:'private'}}));
  assert.throws(()=>s.reserve(context,{...descriptor,signature:'private'}));let touched=false;
  const d={...descriptor};Object.defineProperty(d,'idempotencyKey',{enumerable:true,get(){touched=true;return 'key';}});assert.throws(()=>s.reserve(context,d));assert.equal(touched,false);
  s.reserve(context,descriptor);const key=[...h.values.keys()][0];for(const raw of ['{','x'.repeat(4097),JSON.stringify({...descriptor,credentials:'secret'})]){h.values.set(key,raw);assert.throws(()=>s.read(context));}
});
test('failed write/readback and reentrant storage reject without overwrite or fallback',()=>{
  const h=harness();h.storage.setItem=()=>{};const s=create({storage:h.storage});assert.throws(()=>s.reserve(context,descriptor));assert.equal(h.values.size,0);
  let store;const storage={getItem:()=>{store.read(context);return null;},setItem:()=>{throw Error('must not write');}};store=create({storage});assert.throws(()=>store.read(context));
});
