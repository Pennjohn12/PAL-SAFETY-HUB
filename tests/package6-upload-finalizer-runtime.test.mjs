import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import path from 'node:path';
import vm from 'node:vm';
import {buildUploadFinalizerRuntimeSource} from '../tools/package6-upload-finalizer-runtime-source.mjs';
function load(bundle){const cache=new Map();function visit(name){if(cache.has(name))return cache.get(name).exports;assert.ok(Object.hasOwn(bundle.files,name),name);const module={exports:{}};cache.set(name,module);
  const local=spec=>{if(['crypto','node:crypto'].includes(spec))return crypto;assert.ok(spec.startsWith('.'));let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';return visit(target);};
  vm.runInNewContext('(function(require,module,exports){'+bundle.files[name]+'\n})',{Buffer})(local,module,module.exports);return module.exports;
}return visit(bundle.manifest.entry);}
function fixture(){const bundle=buildUploadFinalizerRuntimeSource(),factory=load(bundle);let mode='enabled',calls=0,collections=0,buckets=0,files=0,wrongDb=false,wrongApp=false,wrongBucket=false,reenter=false;
  const app={options:{projectId:'pal-safety-hub-staging',storageBucket:'synthetic-p6-vault'}},hash=v=>createHash('sha256').update(v).digest('hex');
  const data={intakeId:'synthetic-intake',authorizationId:'synthetic-grant',token:'synthetic-token',grantToken:'synthetic-secret'};
  const rows={newHireIntakes:{publicAccess:{tokenHash:hash(data.token),expiresAt:{toMillis:()=>Date.now()+60000}}},publicIntakeUploadAuthorizations:{intakeId:data.intakeId,state:'issued',grantTokenHash:hash(data.grantToken),expiresAt:{toMillis:()=>Date.now()+60000}}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const options={app,HttpsError,FieldValue:{serverTimestamp:()=>({synthetic:true})},expectedBucket:app.options.storageBucket,readActivationMode:()=>mode,
    getFirestore:provided=>{calls++;assert.equal(provided,app);if(reenter)mode='disabled';return {projectId:wrongDb?'other-project':'pal-safety-hub-staging',collection:name=>{collections++;return {doc:()=>({get:async()=>({exists:true,data:()=>rows[name]})})};},runTransaction:()=>{throw Error('unexpected transaction');}};},
    getStorage:provided=>{calls++;assert.equal(provided,app);return {app:wrongApp?{}:app,bucket:name=>{buckets++;assert.equal(name,options.expectedBucket);return {name:wrongBucket?'other-bucket':name,file:()=>{files++;throw Error('unexpected object request');}};}};},queueInitialScan:async()=>{throw Error('unexpected queue');},updateInitialScanRecord:async()=>{throw Error('unexpected recovery');}};
  const handler=factory.createUploadFinalizerRuntimeCandidate(options);
  return {bundle,data,handler,options,counts:()=>({calls,collections,buckets,files}),mode:v=>mode=v,wrongDb:()=>wrongDb=true,wrongApp:()=>wrongApp=true,wrongBucket:()=>wrongBucket=true,reenter:()=>reenter=true};
}
test('explicit app adapter closure is inactive and disabled handler resolves no SDK providers or body',async()=>{
  const f=fixture();f.mode('disabled');let touched=0;await assert.rejects(f.handler.finalize({get data(){touched++;throw Error('PRIVATE body');}}));
  assert.equal(touched,0);assert.deepEqual(f.counts(),{calls:0,collections:0,buckets:0,files:0});assert.equal(f.bundle.manifest.files.length,4);assert.equal(f.bundle.manifest.executionReady,false);
  assert.doesNotMatch(f.bundle.files[f.bundle.manifest.entry],/initializeApp|require\(['"]firebase|process\.env|credential/);
  assert.throws(()=>buildUploadFinalizerRuntimeSource(()=>Buffer.from('changed')),/SOURCE_DRIFT/);
});
test('wrong database project Storage app and bucket name refuse before object access',async()=>{
  for(const configure of [f=>f.wrongDb(),f=>f.wrongApp(),f=>f.wrongBucket()]){const f=fixture();configure(f);await assert.rejects(f.handler.finalize({data:f.data}),e=>e.code==='failed-precondition');assert.equal(f.counts().files,0);}
  const positive=fixture();await assert.rejects(positive.handler.finalize({data:positive.data}),e=>e.code==='unavailable');assert.equal(positive.counts().buckets,1);assert.equal(positive.counts().files,1); // synthetic object trap reached, not a Storage acceptance pass
});
test('provider reentry and app/bucket drift cannot resolve a wrong or disabled store',async()=>{
  const f=fixture();f.reenter();await assert.rejects(f.handler.finalize({data:f.data}));assert.equal(f.counts().collections,0);
  for(const mutate of [o=>o.app.options.projectId='other-project',o=>o.app.options.storageBucket='different-bucket']){const other=fixture();mutate(other.options);await assert.rejects(other.handler.finalize({data:other.data}));assert.equal(other.counts().calls,0);}
});

test('standalone finalizer runtime refuses control-character bucket drift before body or providers',async()=>{
  for(const suffix of ['\n','\r','\r\n','\0']){
    const f=fixture();f.options.app.options.storageBucket+=suffix;let touched=0;
    await assert.rejects(f.handler.finalize({get data(){touched++;throw Error('PRIVATE');}}),e=>e.code==='failed-precondition');
    assert.equal(touched,0);assert.equal(f.counts().calls,0);
    const options={...f.options,expectedBucket:f.options.app.options.storageBucket};
    assert.throws(()=>load(f.bundle).createUploadFinalizerRuntimeCandidate(options),e=>e.code==='failed-precondition');
    assert.equal(f.counts().calls,0);
  }
});
