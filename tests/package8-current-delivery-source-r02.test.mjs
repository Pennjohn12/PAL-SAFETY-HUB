import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import {buildCurrentDeliverySourceR02,BASE_PATH,BASE_VERSION,DELIVERY_FACTORY,DELIVERY_PINS,DELIVERY_ROUTES}
  from '../tools/package8-current-delivery-source-r02.mjs';
import {readCurrentSourceInput,sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';

test('new76-output source preserves archived73/main17 and binds four current browser modules with explicit transitions',()=>{
  const b=buildCurrentDeliverySourceR02(),base=JSON.parse(readCurrentSourceInput(BASE_PATH));
  assert.equal(b.baseSourceVersion,BASE_VERSION);assert.equal(Object.keys(b.files).length,76);
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest})));
  for(const row of base.manifest.files){assert.equal(b.files[row.path],base.files[row.path]);assert.deepEqual(b.manifest.files.find(r=>r.path===row.path),row);}
  assert.equal(b.manifest.main,base.manifest.main);assert.deepEqual(b.manifest.callableNames,base.manifest.callableNames);
  assert.deepEqual(b.manifest.deliveryCallableNames,DELIVERY_ROUTES);assert.equal(b.provenance.baseInputsVerified,70);
  assert.equal(b.browserManifest.length,4);assert.equal(validateCurrentSourceClosure(b.files),true);
  for(const row of b.browserManifest){assert.equal(sha(b.browserFiles[row.path]),row.sha256);assert.equal(row.sha256,DELIVERY_PINS[row.path]);}
  assert.deepEqual(b.provenance.browserTransitions.map(r=>r.treatment),['UNCHANGED','SUPERSEDED_SOURCE_ONLY_NO_INHERITED_ACCEPTANCE']);
  assert.equal(b.provenance.archivedR01Rebuilt,false);
  for(const [key,value]of Object.entries(b.acceptance))assert.equal(value,key==='sourcePrepared');
});
test('newsource refuses drift in archived record canonical base current recovery and browser bytes',()=>{
  for(const target of [BASE_PATH,'functions/linked-field-history-catalog.js','functions/daily-safety-completion-callable-candidate.js',
    'functions/daily-safety-signoff-recovery-service.js','functions/daily-safety-signoff-recovery-callable-candidate.js',
    'assets/js/daily-safety-signoff-page.js','assets/js/daily-safety-signoff-workspace.js','assets/js/daily-safety-signoff-recovery-store.js']){
    assert.throws(()=>buildCurrentDeliverySourceR02(name=>{const b=readCurrentSourceInput(name);return name===target?Buffer.concat([b,Buffer.from('\n')]):b;}),/P8_CURRENT_DELIVERY_SOURCE_R02_DENIED/);
  }
});
test('inactive aggregate composes exact12 guarded routes without SDK/backend construction or caller classifier',async()=>{
  const b=buildCurrentDeliverySourceR02(),cache=new Map(),externals=[];
  function load(name){if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(b.files,name));const m={exports:{}};cache.set(name,m);
    if(name.endsWith('.json'))m.exports=JSON.parse(b.files[name]);else new Function('require','module','exports',b.files[name])(spec=>{
      if(spec==='node:crypto'){externals.push(spec);return crypto;}assert.ok(spec.startsWith('.'),'external SDK forbidden');
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';return load(target);
    },m,m.exports);return m.exports;}
  const factory=load(DELIVERY_FACTORY),settings=[];
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const trap=new Proxy({},{get(){throw Error('backend accessed while disabled');}});
  const options={onCall:(config,fn)=>{settings.push(config);return fn;},HttpsError,db:trap,authApi:trap,Timestamp:()=>{},FieldValue:()=>{},now:()=>1000,
    readActivationMode:()=> 'disabled',serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=factory(options);assert.deepEqual(Object.keys(routes),DELIVERY_ROUTES);assert.equal(settings.length,12);assert.ok(Object.isFrozen(routes));
  for(const fn of Object.values(routes)){const request={auth:{uid:'synthetic-owner'}};Object.defineProperty(request,'data',{enumerable:true,get(){throw Error('body read while disabled');}});
    await assert.rejects(fn(request),{code:'failed-precondition'});}
  assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}),/DAILY_DELIVERY_RECOVERY_FACTORY_UNAVAILABLE/);
  assert.ok(externals.every(name=>name==='node:crypto'));
});
