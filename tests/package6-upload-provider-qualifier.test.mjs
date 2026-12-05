import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildUploadScanQueueSource} from '../tools/package6-upload-scan-queue-source.mjs';
import {loadUploadProviderQualificationSource,qualifyUploadNativeProviders} from '../tools/package6-upload-provider-qualifier.mjs';
function fixture(){
  const active=[];let initialized=0,terminated=0,deleted=0,buckets=0;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const credential=Object.freeze({synthetic:true});
  const value={bundle:buildUploadScanQueueSource(),syntheticCredential:credential,
    apps:{getApps:()=>active,initializeApp:(options,name)=>{initialized++;assert.equal(name,'pal-p6-upload-provider-qualification');const app={options};active.push(app);return app;},deleteApp:async app=>{deleted++;active.splice(active.indexOf(app),1);}},
    firestore:{FieldValue:{serverTimestamp:()=>assert.fail('no sentinel evaluation'),delete:()=>assert.fail('no sentinel evaluation')},getFirestore:app=>({projectId:app.options.projectId,terminate:async()=>{terminated++;},collection:()=>assert.fail('no data calls')})},
    storage:{getStorage:app=>({app,bucket:name=>{buckets++;return {name,file:()=>assert.fail('no object calls')};}})},
    https:{HttpsError,onCall:(caps,handler)=>{const fn=()=>assert.fail('no HTTP');fn.run=handler;fn.__endpoint={platform:'gcfv2',region:[caps.region],timeoutSeconds:caps.timeoutSeconds,
      availableMemoryMb:512,maxInstances:caps.maxInstances,serviceAccountEmail:caps.serviceAccount,callableTrigger:{}};return fn;}}};
  return {value,active,counts:()=>({initialized,terminated,deleted,buckets})};
}
test('prepared upload qualifier composes actual six-file source with no-RPC provider stand-ins and exact denials',async()=>{
  const f=fixture();assert.deepEqual(await qualifyUploadNativeProviders(f.value),{nativeProviderBindings:2,routes:1,disabledDenials:1,missingGrantDenials:1,backendTouches:0,appsRemaining:0});
  assert.deepEqual(f.counts(),{initialized:1,terminated:1,deleted:1,buckets:2});assert.equal(f.active.length,0);
});
test('source drift including rehashed source cannot initialize an app or evaluate an injected marker',async()=>{
  const f=fixture(),bundle=structuredClone(f.value.bundle),name=bundle.manifest.entry;
  bundle.files[name]+="\nthrow Error('PRIVATE must not evaluate');";
  const row=bundle.manifest.files.find(row=>row.path===name);row.bytes=Buffer.byteLength(bundle.files[name]);row.sha256=createHash('sha256').update(bundle.files[name]).digest('hex');
  assert.throws(()=>loadUploadProviderQualificationSource(bundle),/^Error: P6_UPLOAD_PROVIDER_DENIED$/);
  f.value.bundle=bundle;await assert.rejects(qualifyUploadNativeProviders(f.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_SOURCE\|CLOSURE_PASS$/);assert.equal(f.counts().initialized,0);
});
test('wrong app project or either bucket and missing FieldValue stop without backend operations and close the app',async()=>{
  for(const mutate of [f=>{const init=f.value.apps.initializeApp;f.value.apps.initializeApp=(...args)=>{const app=init(...args);app.options.projectId='pal-safety-hub';return app;};},
    f=>f.value.firestore.getFirestore=()=>({projectId:'wrong',terminate:async()=>{}}),f=>f.value.storage.getStorage=()=>({app:{},bucket:()=>assert.fail()}),
    f=>{const get=f.value.storage.getStorage;f.value.storage.getStorage=app=>({...get(app),bucket:()=>({name:'wrong-source'})});},
    f=>{const get=f.value.storage.getStorage;f.value.storage.getStorage=app=>{const s=get(app);s.bucket=name=>({name:name.endsWith('-scan')?'wrong':name});return s;};},
    f=>delete f.value.firestore.FieldValue.delete]){
    const f=fixture();mutate(f);await assert.rejects(qualifyUploadNativeProviders(f.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_(APP|PROVIDERS)\|CLOSURE_PASS$/);assert.equal(f.active.length,0);
  }
});
test('callable resource drift and false disabled denial cannot earn a qualification pass',async()=>{
  for(const mutate of [fn=>fn.__endpoint.maxInstances=1,fn=>fn.__endpoint.secretEnvironmentVariables=[{key:'PRIVATE'}],
    fn=>fn.run=async()=>{throw Error('PRIVATE wrong denial');}]){
    const f=fixture(),onCall=f.value.https.onCall;f.value.https.onCall=(...args)=>{const fn=onCall(...args);mutate(fn);return fn;};
    await assert.rejects(qualifyUploadNativeProviders(f.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_(REGISTRATION|DISABLED)\|CLOSURE_PASS$/);assert.equal(f.active.length,0);
  }
});
test('primary provider failure and SDK closure failure stay separate and sanitized',async()=>{
  const f=fixture();f.value.storage.getStorage=()=>{throw Error('PRIVATE provider key');};f.value.apps.deleteApp=async()=>{throw Error('PRIVATE close key');};
  await assert.rejects(qualifyUploadNativeProviders(f.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_PROVIDERS\|CLOSURE_FAILED$/);assert.equal(f.counts().terminated,1);
  const close=fixture();close.value.apps.deleteApp=async()=>{throw Error('PRIVATE');};
  await assert.rejects(qualifyUploadNativeProviders(close.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_NONE\|CLOSURE_FAILED$/);
});
test('existing app or absent synthetic credential is refused without initializing another app',async()=>{
  for(const mutate of [f=>f.active.push({name:'unrelated'}),f=>f.value.syntheticCredential=null]){
    const f=fixture();mutate(f);await assert.rejects(qualifyUploadNativeProviders(f.value),/^Error: P6_UPLOAD_PROVIDER_PRIMARY_SOURCE\|CLOSURE_(PASS|FAILED)$/);assert.equal(f.counts().initialized,0);assert.equal(f.counts().deleted,0);
  }
});

test('covered-load failures retain exact fixed class and independent closure without reading provider getters',async()=>{
  for(const code of ['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL']){
    const f=fixture();f.value.storage.getStorage=()=>{throw Object.assign(Error('PRIVATE provider error'),{code});};
    await assert.rejects(qualifyUploadNativeProviders(f.value),error=>error.code===code&&error.message==='P6_UPLOAD_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_PASS');
    assert.equal(f.active.length,0);
  }
  let reads=0;const f=fixture(),failure={};Object.defineProperty(failure,'code',{get(){reads++;throw Error('PRIVATE');}});
  f.value.storage.getStorage=()=>{throw failure;};
  await assert.rejects(qualifyUploadNativeProviders(f.value),error=>error.code===undefined&&error.message==='P6_UPLOAD_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_PASS');assert.equal(reads,0);
  const both=fixture();both.value.storage.getStorage=()=>{throw Object.assign(Error('PRIVATE'),{code:'LOAD_RESOLUTION'});};both.value.apps.deleteApp=async()=>{throw Error('PRIVATE');};
  await assert.rejects(qualifyUploadNativeProviders(both.value),error=>error.code==='LOAD_RESOLUTION'&&error.message==='P6_UPLOAD_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_FAILED');
});
