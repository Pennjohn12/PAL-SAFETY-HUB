import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import {buildCurrentDeliverySourceR03,readConnectedSourceInput,BASE_PATH,BASE_VERSION,DELIVERY_FACTORY,DELIVERY_ROUTES,HOST_PATH,PROJECT_SHA,OUTSIDE_SHA}
  from '../tools/package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';
test('connected79 source preserves all76/default17 and pins seven-browser import closure plus disabled host without page contents',()=>{
  const b=buildCurrentDeliverySourceR03(),base=JSON.parse(readConnectedSourceInput(BASE_PATH));
  assert.equal(b.baseSourceVersion,BASE_VERSION);assert.equal(Object.keys(b.files).length,79);assert.equal(b.browserManifest.length,7);
  assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest})));
  for(const row of base.manifest.files){assert.equal(b.files[row.path],base.files[row.path]);assert.deepEqual(b.manifest.files.find(r=>r.path===row.path),row);}
  assert.equal(b.manifest.main,base.manifest.main);assert.deepEqual(b.manifest.callableNames,base.manifest.callableNames);assert.equal(b.manifest.callableNames.length,17);
  for(const row of base.browserManifest)assert.equal(b.browserFiles[row.path],base.browserFiles[row.path]);
  assert.equal(validateCurrentSourceClosure(b.files),true);assert.deepEqual(b.manifest.deliveryCallableNames,DELIVERY_ROUTES);
  assert.equal(b.provenance.baseInputsVerified,base.provenance.inputs.length);assert.equal(b.provenance.oldRecordsOrBuildersRebuilt,false);
  assert.equal(b.provenance.projects.sha256,PROJECT_SHA);assert.equal(b.provenance.projects.outsideSha256,OUTSIDE_SHA);assert.equal(b.provenance.projects.embedded,false);
  assert.equal(Object.hasOwn(b.files,'projects.html'),false);assert.equal(Object.hasOwn(b.browserFiles,'projects.html'),false);
  assert.equal(b.hostBlock,readConnectedSourceInput(HOST_PATH).toString());assert.match(b.hostBlock,/PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = false/);
  assert.equal(b.manifest.requireRewrites.length-base.manifest.requireRewrites.length,3);
  for(const [key,value]of Object.entries(b.acceptance))assert.equal(value,key==='sourcePrepared');
});
test('connected source rejects drift in archive canonical dependencies new recovery browser host and preserved page bytes',()=>{
  for(const name of [BASE_PATH,'functions/daily-safety-revision-service.js','functions/daily-safety-revision-recovery-service.js',
    'functions/daily-safety-revision-recovery-callable-candidate.js','assets/js/daily-safety-project-revision.js','assets/js/daily-safety-project-panel.js',
    'assets/js/daily-safety-signoff-page.js','assets/js/daily-safety-revision-recovery-store.js',HOST_PATH,'projects.html','tools/package8-authoring-reload-r01.json']){
    assert.throws(()=>buildCurrentDeliverySourceR03(p=>{const b=readConnectedSourceInput(p);return p===name?Buffer.concat([b,Buffer.from('\n')]):b;}),/R03_DENIED/);
  }
});
test('fixed aggregate binds13 inactive routes and rejects authority injection without SDK or backend access',async()=>{
  const b=buildCurrentDeliverySourceR03(),cache=new Map(),externals=[];
  function load(name){if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(b.files,name));const m={exports:{}};cache.set(name,m);
    if(name.endsWith('.json'))m.exports=JSON.parse(b.files[name]);else new Function('require','module','exports',b.files[name])(spec=>{
      if(spec==='node:crypto'){externals.push(spec);return crypto;}assert.ok(spec.startsWith('.'),'SDK/external module forbidden');
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';return load(target);
    },m,m.exports);return m.exports;}
  const factory=load(DELIVERY_FACTORY),settings=[];
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const trap=new Proxy({},{get(){throw Error('backend touched');}});
  const options={onCall:(config,fn)=>{settings.push(config);return fn;},HttpsError,db:trap,authApi:trap,Timestamp:()=>{},FieldValue:()=>{},now:()=>1000,
    readActivationMode:()=> 'disabled',serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=factory(options);assert.deepEqual(Object.keys(routes),DELIVERY_ROUTES);assert.equal(settings.length,13);
  for(const route of Object.values(routes)){const request={auth:{uid:'synthetic-owner'}};Object.defineProperty(request,'data',{enumerable:true,get(){throw Error('body touched');}});
    await assert.rejects(route(request),{code:'failed-precondition'});}
  assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}),/AUTHORING_FACTORY_UNAVAILABLE/);
  assert.ok(externals.every(name=>name==='node:crypto'));
});
