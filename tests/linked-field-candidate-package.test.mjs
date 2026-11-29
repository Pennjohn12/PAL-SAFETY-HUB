// Evaluates only local dependency-free source with explicit SDK-port models.
// NOT actual Firebase SDK discovery, auth verification, network or deployment.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {qualifyClosedCandidate} from '../tools/package8-closed-native-sdk-check.mjs';
import {qualifyReviewerStatusCandidate} from '../tools/package8-reviewer-status-sdk-check.mjs';
const require=createRequire(import.meta.url),root=fileURLToPath(new URL('../',import.meta.url));
const python='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
for(const [includeStatus,count,exports] of [[false,45,10],[true,47,11]])test(`actual ${count}-file candidate source loads with closed mocked SDK ports and declares ${exports} disabled callables without host-relative fallbacks`,async()=>{
  const command="import importlib.util,json; s=importlib.util.spec_from_file_location('candidate','tools/package8-linked-field-candidate-source.py'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); f,r=m.build_candidate(include_assignment_status="+(includeStatus?'True':'False')+"); print(json.dumps({'files':{k:v.decode('utf8') for k,v in f.items()},'manifest':r}))";
  const result=spawnSync(python,['-I','-B','-c',command],{cwd:root,encoding:'utf8',timeout:10000,maxBuffer:2097152,windowsHide:true});
  assert.equal(result.status,0,result.stderr);assert.equal(result.stderr,'');
  const {files,manifest}=JSON.parse(result.stdout),cache=new Map(),registrations=[];let backendCalls=0,initializations=0;
  const verify=values=>{assert.equal(Object.keys(values).length,count);assert.equal(manifest.files.length,count);
    const names=new Set();for(const row of manifest.files){assert.ok(!names.has(row.path));names.add(row.path);
      assert.equal(Buffer.byteLength(values[row.path]),row.bytes);assert.equal(createHash('sha256').update(values[row.path]).digest('hex'),row.sha256);}};
  verify(files);assert.throws(()=>verify({...files,'index.js':files['index.js']+'\n'}));
  const blocked=()=>{backendCalls++;throw Error('backend must not execute');};
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const db={runTransaction:blocked,doc:blocked,collection:blocked},authApi={getUser:blocked};
  const firestore=Object.assign(()=>db,{Timestamp,FieldValue});
  const admin={apps:[],initializeApp(){initializations++;this.apps.push({});},firestore,auth:()=>authApi,storage:()=>({})};
  const onCall=(options,callback)=>{registrations.push(options);callback.run=callback;callback.__endpoint={platform:'gcfv2',region:[options.region],
    timeoutSeconds:options.timeoutSeconds,availableMemoryMb:256,minInstances:options.minInstances,maxInstances:options.maxInstances,
    concurrency:options.concurrency,cpu:options.cpu,serviceAccountEmail:options.serviceAccount,callableTrigger:{}};return callback;};
  class Param{constructor(name){this.name=name;this.options={};}value(){return this.name.endsWith('ACTIVATION_MODE')?'disabled':
    'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';}}
  const stubs={'firebase-admin':admin,'firebase-admin/firestore':{Timestamp,FieldValue},'firebase-admin/auth':{},'firebase-admin/storage':{},
    'firebase-functions/v2/https':{onCall,HttpsError},'firebase-functions/params':{defineString:name=>new Param(name)}};
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(files,name),'packaged source only: '+name);
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else{
      const local=specifier=>{
        if(specifier==='node:crypto')return require('node:crypto');
        if(Object.hasOwn(stubs,specifier))return stubs[specifier];
        assert.ok(specifier.startsWith('.'),'no unknown external SDK');
        let relative=path.posix.normalize(path.posix.join(path.posix.dirname(name),specifier));
        assert.ok(!relative.startsWith('../')&&!relative.startsWith('/'),'no host escape');
        if(!path.posix.extname(relative))relative+='.js';return load(relative);
      };
      new Function('require','module','exports',files[name])(local,module,module.exports);
    }
    return module.exports;
  }
  const functions=load(JSON.parse(files['package.json']).main);
  assert.deepEqual(Object.keys(functions).sort(),manifest.callableNames);assert.equal(registrations.length,exports);assert.equal(initializations,1);
  let bodyReads=0;const request={auth:{uid:'synthetic-server'}};
  Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;throw Error('private');}});
  for(const name of Object.keys(functions)){
    await assert.rejects(functions[name]({}),e=>e.code==='unauthenticated');
    await assert.rejects(functions[name](request),e=>e.code==='failed-precondition');
  }
  assert.equal(backendCalls,0);assert.equal(bodyReads,0);
  for(const caps of registrations){
    assert.deepEqual(Object.keys(caps).sort(),['region','timeoutSeconds','memory','minInstances','maxInstances','concurrency','cpu','serviceAccount'].sort());
    assert.equal(caps.region,'us-central1');assert.equal(caps.timeoutSeconds,30);assert.equal(caps.memory,'256MiB');
    assert.equal(caps.minInstances,0);assert.equal(caps.maxInstances,1);assert.equal(caps.concurrency,1);assert.equal(caps.cpu,1);
    if(typeof caps.serviceAccount==='string')assert.equal(caps.serviceAccount,'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com');
    else{assert.ok(caps.serviceAccount instanceof Param);assert.equal(caps.serviceAccount.name,'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT');
      assert.equal(caps.serviceAccount.value(),'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com');}
  }
  assert.ok(Object.isFrozen(functions));
  const external={...stubs,'node:crypto':require('node:crypto')};
  // Historical actual-SDK qualifier is intentionally NOT repinned/rearmed.
  // Its44-file boundary must reject either changed composition.
  await assert.rejects(qualifyClosedCandidate({files,manifest,external}));
  if(includeStatus){
    assert.deepEqual(await qualifyReviewerStatusCandidate({files,manifest,external}),{exports:11,bodyReads:0});
    await assert.rejects(qualifyReviewerStatusCandidate({files:{...files,'index.js':files['index.js']+'\n'},manifest,external}));
    await assert.rejects(qualifyReviewerStatusCandidate({files,manifest,external:{...external,'firebase-functions/v2/https':{HttpsError,
      onCall:(options,callback)=>{const fn=onCall(options,callback);fn.__endpoint.cpu=2;return fn;}}}}));
  }
  assert.equal(initializations,1);assert.equal(backendCalls,0);
});
