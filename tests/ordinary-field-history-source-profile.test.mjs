// Closed CJS/source + SDK-port MODEL only. No external SDK resolution/execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {qualifyReviewerStatusCandidate} from '../tools/package8-reviewer-status-sdk-check.mjs';
import {qualifyOrdinaryHistoryCandidate} from '../tools/package8-ordinary-history-sdk-check.mjs';
const require=createRequire(import.meta.url);
test('closed fifty-file/thirteen-route profile has exact pins and zero disabled model body/store/key access; old qualifier refuses it',async()=>{
  const python='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
  assert.equal(createHash('sha256').update(fs.readFileSync(python)).digest('hex'),'7a4102b91959bb234507850ea584e1d31d300a6831b171e4aadc59ff592f0234');
  const command="import importlib.util,json; s=importlib.util.spec_from_file_location('ordinary','tools/package8-ordinary-history-source.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);f,r=m.build_ordinary_candidate();print(json.dumps({'files':{k:v.decode('utf8') for k,v in f.items()},'manifest':r}))";
  const result=spawnSync(python,['-I','-B','-c',command],{encoding:'utf8',timeout:10000,maxBuffer:2097152,windowsHide:true});
  assert.equal(result.status,0,result.stderr);assert.equal(result.stderr,'');
  assert.ok(Buffer.byteLength(result.stdout)<=1048576);
  const {files,manifest}=JSON.parse(result.stdout),cache=new Map(),caps=[];
  assert.deepEqual(manifest,JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json','utf8')));
  assert.equal(Object.keys(files).length,50);assert.equal(manifest.files.length,50);assert.equal(manifest.canonicalFiles,32);
  const provider=files['linked-field-candidate.js'].match(/readCursorKey:\(\)=>\{([\s\S]*?)\},serviceAccount/);
  assert.ok(provider);const keyProvider=value=>new Function('ordinaryCursorSecret','Buffer','return ()=>{'+provider[1]+'}')({value:()=>value},Buffer)();
  assert.equal(keyProvider('ab'.repeat(32)).length,32);
  for(const value of ['ab'.repeat(32)+'\n','AB'.repeat(32),'a'.repeat(63),undefined,Buffer.alloc(32)])assert.throws(()=>keyProvider(value));
  for(const row of manifest.files){assert.equal(Buffer.byteLength(files[row.path]),row.bytes);assert.equal(createHash('sha256').update(files[row.path]).digest('hex'),row.sha256);}
  let store=0,keys=0,body=0,initialized=0;
  const forbidden=()=>{store++;throw Error('UNEXPECTED_STORE');};
  class Timestamp{}class FieldValue{static serverTimestamp(){return new FieldValue();}}
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  class Param{constructor(name){this.name=name;this.options={};}value(){
    if(this.name==='PAL_ORDINARY_HISTORY_CURSOR_KEY'){keys++;throw Error('UNEXPECTED_KEY_READ');}
    return this.name.endsWith('ACTIVATION_MODE')?'disabled':'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';}}
  const db={doc:forbidden,collection:forbidden,collectionGroup:forbidden,runTransaction:forbidden},authApi={getUser:forbidden};
  const admin={apps:[],initializeApp(){initialized++;this.apps.push({});},auth:()=>authApi,
    firestore:Object.assign(()=>db,{Timestamp,FieldValue}),storage:()=>({})};
  const stubs={'firebase-admin':admin,'firebase-admin/firestore':{Timestamp,FieldValue},'firebase-admin/auth':{},'firebase-admin/storage':{},
    'firebase-functions/v2/https':{HttpsError,onCall:(v,handler)=>{caps.push(v);handler.run=handler;handler.__endpoint={
      platform:'gcfv2',region:[v.region],timeoutSeconds:v.timeoutSeconds,availableMemoryMb:256,minInstances:v.minInstances,
      maxInstances:v.maxInstances,concurrency:v.concurrency,cpu:v.cpu,serviceAccountEmail:v.serviceAccount,callableTrigger:{}};
      if(v.secrets)handler.__endpoint.secretEnvironmentVariables=v.secrets.map(value=>({key:value.name}));return handler;}},
    'firebase-functions/params':{defineString:name=>new Param(name),defineSecret:name=>new Param(name)}};
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(files,name),'closed module missing');const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);else{
      const local=specifier=>{
        if(specifier==='node:crypto')return require('node:crypto');
        if(Object.hasOwn(stubs,specifier))return stubs[specifier];
        assert.ok(specifier.startsWith('.'),'external SDK resolution denied');
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),specifier));
        assert.ok(!target.startsWith('../')&&!target.startsWith('/'));if(!path.posix.extname(target))target+='.js';return load(target);
      };
      new Function('require','module','exports',files[name])(local,module,module.exports);
    }return module.exports;
  }
  const routes=load(JSON.parse(files['package.json']).main);
  assert.equal(Object.keys(routes).length,13);assert.deepEqual(Object.keys(routes).sort(),manifest.callableNames);assert.equal(caps.length,13);assert.equal(initialized,1);
  const r={auth:{uid:'synthetic'}};Object.defineProperty(r,'data',{enumerable:true,get(){body++;throw Error('UNEXPECTED_BODY');}});
  for(const route of Object.values(routes)){
    await assert.rejects(route({}),e=>e.code==='unauthenticated');await assert.rejects(route(r),e=>e.code==='failed-precondition');
  }
  assert.equal(store+keys+body,0);
  assert.equal(caps.filter(c=>Object.hasOwn(c,'secrets')).length,2);
  for(const c of caps){assert.equal(c.region,'us-central1');assert.equal(c.timeoutSeconds,30);assert.equal(c.memory,'256MiB');
    assert.equal(c.minInstances,0);assert.equal(c.maxInstances,1);assert.equal(c.concurrency,1);assert.equal(c.cpu,1);
    if(c.secrets){assert.equal(c.secrets.length,1);assert.equal(c.secrets[0].name,'PAL_ORDINARY_HISTORY_CURSOR_KEY');}}
  await assert.rejects(qualifyReviewerStatusCandidate({files,manifest,external:{...stubs,'node:crypto':require('node:crypto')}}));
  assert.deepEqual(await qualifyOrdinaryHistoryCandidate({files,manifest,external:{...stubs,'node:crypto':require('node:crypto')}}),{exports:13,bodyReads:0});
  await assert.rejects(qualifyOrdinaryHistoryCandidate({files:{...files,'linked-field/ordinary-field-history.js':files['linked-field/ordinary-field-history.js']+'\n'},manifest,external:stubs}));
  for(const mutate of [fn=>{fn.__endpoint.secretEnvironmentVariables=[{key:'OTHER_SECRET'}];},fn=>{fn.__endpoint.cpu=2;}]){
    const external={...stubs,'node:crypto':require('node:crypto'),'firebase-functions/v2/https':{HttpsError,onCall:(v,handler)=>{
      const fn=stubs['firebase-functions/v2/https'].onCall(v,handler);if(v.secrets)mutate(fn);return fn;}}};
    await assert.rejects(qualifyOrdinaryHistoryCandidate({files,manifest,external}));
  }
  assert.equal(store+keys+body,0);assert.ok(Object.isFrozen(routes));
});
