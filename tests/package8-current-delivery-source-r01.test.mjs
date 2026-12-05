import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import {buildCurrentDeliverySourceR01,BASE_PATH,BASE_VERSION,DELIVERY_FACTORY,DELIVERY_PINS,DELIVERY_ROUTES}
  from '../tools/package8-current-delivery-source-r01.mjs';
import {readCurrentSourceInput,sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';

test('delivery closure preserves all69 outputs/main17 and pins its two browser modules',()=>{
  const b=buildCurrentDeliverySourceR01(),base=JSON.parse(readCurrentSourceInput(BASE_PATH));
  assert.equal(b.baseSourceVersion,BASE_VERSION);assert.equal(Object.keys(b.files).length,73);
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest})));
  for(const row of base.manifest.files){
    assert.equal(b.files[row.path],base.files[row.path]);assert.deepEqual(b.manifest.files.find(r=>r.path===row.path),row);
  }
  assert.equal(b.manifest.main,base.manifest.main);
  assert.deepEqual(b.manifest.callableNames,base.manifest.callableNames);
  assert.deepEqual(b.manifest.deliveryCallableNames,DELIVERY_ROUTES);
  assert.equal(b.provenance.canonicalSignatureV2MatchesBundled,true);
  assert.equal(b.provenance.baseInputsVerified,70);
  for(const row of b.browserManifest){assert.equal(sha(b.browserFiles[row.path]),row.sha256);assert.equal(row.sha256,DELIVERY_PINS[row.path]);}
  assert.equal(b.browserManifest.length,2);assert.equal(validateCurrentSourceClosure(b.files),true);
  for(const [k,v]of Object.entries(b.acceptance))assert.equal(v,k==='sourcePrepared');
});

test('delivery closure refuses drift in added sources, V2, browser, base and base canonical dependencies',()=>{
  for(const target of ['functions/daily-safety-completion-callable-candidate.js',
    'functions/daily-safety-revision-signature-v2-service.js','assets/js/daily-safety-signoff-workspace.js',
    BASE_PATH,'functions/linked-field-history-catalog.js']){
    assert.throws(()=>buildCurrentDeliverySourceR01(name=>{
      const bytes=readCurrentSourceInput(name);return name===target?Buffer.concat([bytes,Buffer.from('\n')]):bytes;
    }),/P8_CURRENT_DELIVERY_SOURCE_R01_DENIED/);
  }
});

test('injected inactive factory exposes exactly ten guarded routes without SDK/database initialization',async()=>{
  const b=buildCurrentDeliverySourceR01(),cache=new Map(),externals=[];
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(b.files,name));const m={exports:{}};cache.set(name,m);
    if(name.endsWith('.json'))m.exports=JSON.parse(b.files[name]);
    else new Function('require','module','exports',b.files[name])(spec=>{
      if(spec==='node:crypto'){externals.push(spec);return crypto;}
      assert.ok(spec.startsWith('.'),'external SDK forbidden');
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    },m,m.exports);return m.exports;
  }
  const factory=load(DELIVERY_FACTORY),calls=[];
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const trap=new Proxy({},{get(){throw Error('backend access forbidden while disabled');}});
  const options={onCall:(config,handler)=>{calls.push(config);return handler;},HttpsError,db:trap,authApi:trap,
    Timestamp:()=>{},FieldValue:()=>{},now:()=>1000,readActivationMode:()=> 'disabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=factory(options);assert.deepEqual(Object.keys(routes),DELIVERY_ROUTES);assert.equal(calls.length,10);
  for(const call of Object.values(routes)){
    const request={auth:{uid:'synthetic-owner'}};
    Object.defineProperty(request,'data',{enumerable:true,get(){throw Error('data accessed while disabled');}});
    await assert.rejects(call(request),{code:'failed-precondition'});
  }
  assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}),/DAILY_DELIVERY_FACTORY_UNAVAILABLE/);
  assert.ok(externals.every(x=>x==='node:crypto'));
});
