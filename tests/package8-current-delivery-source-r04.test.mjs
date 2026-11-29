import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import {buildCurrentDeliverySourceR04,BASE_PATH,FACTORY} from '../tools/package8-current-delivery-source-r04.mjs';
import {readConnectedSourceInput} from '../tools/package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from '../tools/package8-current-source-r01.mjs';
test('R04 preserves79 outputs17 defaults and exact disabled host while adding completed view',()=>{
 const b=buildCurrentDeliverySourceR04(),base=JSON.parse(readConnectedSourceInput(BASE_PATH));
 assert.equal(Object.keys(b.files).length,82);assert.equal(b.manifest.files.length,82);assert.equal(b.browserManifest.length,8);
 for(const r of base.manifest.files){assert.equal(b.files[r.path],base.files[r.path]);assert.deepEqual(b.manifest.files.find(x=>x.path===r.path),r);}
 assert.deepEqual(b.manifest.callableNames,base.manifest.callableNames);assert.equal(b.manifest.callableNames.length,17);
 assert.equal(b.manifest.deliveryCallableNames.length,14);assert.equal(b.manifest.deliveryCallableNames.at(-1),'getMyCompletedDailySafetyRevisionV1');
 assert.equal(b.hostBlock,base.hostBlock);assert.equal(validateCurrentSourceClosure(b.files),true);
 for(const r of base.browserManifest)if(r.path!=='assets/js/daily-safety-signoff-page.js')assert.equal(b.browserFiles[r.path],base.browserFiles[r.path]);
 assert.equal(b.sourceVersion,sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest})));
 assert.equal(Object.hasOwn(b.files,'projects.html'),false);for(const [k,v]of Object.entries(b.acceptance))assert.equal(v,k==='sourcePrepared');
});
test('R04 rejects changed source, old snapshot, approved patch, page, and browser dependencies',()=>{
 for(const name of ['tools/package8-current-delivery-source-r04-pins.json',BASE_PATH,'functions/daily-safety-completed-own-view-service.js','functions/daily-safety-completed-own-view-callable-candidate.js','assets/js/daily-safety-signoff-page.js','assets/js/daily-safety-completed-own-view.js','assets/js/daily-safety-project-panel.js','functions/daily-safety-revision-service.js','projects.html','tools/package8-completed-own-view-integration-r01.patch'])
 assert.throws(()=>buildCurrentDeliverySourceR04(p=>{const b=readConnectedSourceInput(p);return p===name?Buffer.concat([b,Buffer.from('\n')]):b;}),/R04_DENIED/);
});
test('new aggregate exposes14 disabled routes and rejects injected authority before backend access',async()=>{
 const b=buildCurrentDeliverySourceR04(),cache=new Map();
 function load(name){if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(b.files,name));const m={exports:{}};cache.set(name,m);
 if(name.endsWith('.json'))m.exports=JSON.parse(b.files[name]);else new Function('require','module','exports',b.files[name])(spec=>{
 if(spec==='node:crypto')return crypto;assert.ok(spec.startsWith('.'),'no external or SDK import');let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';return load(target);},m,m.exports);return m.exports;}
 const factory=load(FACTORY),settings=[];class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
 const trap=new Proxy({},{get(){throw Error('backend touched');}}),options={onCall:(c,fn)=>{settings.push(c);return fn;},HttpsError,db:trap,authApi:trap,Timestamp:()=>{},FieldValue:()=>{},now:()=>1000,readActivationMode:()=> 'disabled',serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
 const routes=factory(options);assert.deepEqual(Object.keys(routes),b.manifest.deliveryCallableNames);assert.equal(settings.length,14);
 for(const route of Object.values(routes)){const request={auth:{uid:'synthetic'}};Object.defineProperty(request,'data',{enumerable:true,get(){throw Error('body touched');}});await assert.rejects(route(request),{code:'failed-precondition'});}
 assert.throws(()=>factory({...options,canUseLegacyFieldForm:()=>true}),/COMPLETED_FACTORY_UNAVAILABLE/);
});

test('self source must be bounded UTF8 bytes',()=>{for(const bad of ['text',Buffer.from([255]),Buffer.alloc(1048577)])assert.throws(()=>buildCurrentDeliverySourceR04(p=>p==='tools/package8-current-delivery-source-r04.mjs'?bad:readConnectedSourceInput(p)),/R04_DENIED/);});
