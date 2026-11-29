import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {buildDailyCompletionSource,buildDailyCompletionRules,buildRevisionSignatureV2Source,COMPLETION_PINS} from '../tools/package8-daily-completion-source.mjs';
import {buildDailySafetyRevisionSource} from '../tools/package8-daily-safety-revision-source.mjs';
import {completionFixture} from './helpers/daily-revision-completion-fixture.mjs';
const read=p=>fs.readFileSync(new URL('../'+p,import.meta.url));
export function loadCompletionFactory(){
  const built=buildDailyCompletionSource(),cache=new Map(),native=createRequire(import.meta.url);
  const load=name=>{if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(built.files,name));const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(built.files[name]);
    else new Function('module','exports','require',built.files[name])(module,module.exports,spec=>{
      if(spec==='node:crypto')return native(spec);assert.ok(spec.startsWith('.'));let p=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(p))p+='.js';return load(p);});return module.exports;};
  return load(built.manifest.completionFactory);
}
test('completion closure preserves all65 qualified bytes main and exports while keeping new69 unqualified and browser namespaces denied',()=>{
  const base=buildDailySafetyRevisionSource(),built=buildDailyCompletionSource();assert.equal(Object.keys(built.files).length,69);
  for(const [p,s]of Object.entries(base.files))assert.equal(built.files[p],s);
  assert.deepEqual(built.manifest.callableNames,base.manifest.callableNames);assert.equal(built.manifest.main,base.manifest.main);
  assert.match(built.manifest.qualification,/UNQUALIFIED/);
  for(const [p,s]of Object.entries(built.files))if(p.endsWith('.js'))new vm.Script(s,{filename:p});
  const rules=buildDailyCompletionRules();for(const name of ['dailySafetyRevisionCompletions','dailySafetyRevisionCompletionOperations','dailySafetyRevisionCompletionAudits'])
    assert.ok(rules.rules.includes('match /'+name+'/{document=**} { allow read, write: if false; }'));
});
test('signature v2 is exactly the two reviewed transformations of pinned v1; source pin drift refuses before evaluation',()=>{
  const original=read('functions/daily-safety-revision-signature-service.js').toString('utf8');
  assert.equal(buildRevisionSignatureV2Source().replace("VERSION='daily-safety-revision-signature-v2'","VERSION='daily-safety-revision-signature-v1'")
    .replace('operation:{...common,request:r,result},','operation:{...common,result},'),original);
  assert.throws(()=>buildRevisionSignatureV2Source(()=>Buffer.from(original+' ')),{message:'DAILY_COMPLETION_SOURCE_DENIED'});
  for(const p of Object.keys(COMPLETION_PINS))assert.throws(()=>buildDailyCompletionSource(n=>n===p?Buffer.concat([read(n),Buffer.from(' ')]):read(n)),{message:'DAILY_COMPLETION_SOURCE_DENIED'});
});
test('closed completion factory refuses classifier injection and all10 disabled methods dispatch nothing',async()=>{
  const factory=loadCompletionFactory();let requests=0,bodyReads=0;
  const blocked=()=>{requests++;throw Error('private external request');};
  class Timestamp{get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const options={db:{doc:blocked,collection:blocked,runTransaction:blocked},authApi:{getUser:blocked},now:blocked,readActivationMode:()=> 'disabled',Timestamp,FieldValue};
  assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}));const service=factory(options);assert.equal(Object.keys(service).length,10);
  const request=Object.defineProperty({},'data',{enumerable:true,get(){bodyReads++;throw Error('private body');}});
  for(const [name,method]of Object.entries(service))await assert.rejects(name==='authorizeStoredSignerInTransaction'?method({}, {},request):method(request),{code:'permission-denied'});
  assert.equal(requests,0);assert.equal(bodyReads,0);
});
test('actual new69 generated factory completes and confirms a request-bound signed journey with model Timestamp projections only',async()=>{
  const f=await completionFixture(),factory=loadCompletionFactory();
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const db={...f.options.db,runTransaction:(callback,options)=>f.options.db.runTransaction(tx=>callback({...tx,get:async ref=>{
    const snap=await tx.get(ref);if(!snap.exists||typeof snap.data!=='function')return snap;
    return {...snap,data:()=>{const row=snap.data();if(row.createdAt)row.createdAt=new Timestamp(row.createdAt.seconds+900,row.createdAt.nanoseconds);return row;}};
  }}),options)};
  const service=factory({db,authApi:f.options.authApi,now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const result=await service.finalizeRevision(f.request());assert.equal(result.status,'revision-completed');
  assert.deepEqual(await service.reconcileRevisionCompletion(f.request()),result);assert.equal(f.completions().length,3);assert.equal(f.counts().commits,5);
});
