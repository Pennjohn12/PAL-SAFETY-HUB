import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {env} from './helpers/package6-upload-runtime-fixture.mjs';
import {inspectUploadFlowHostSettingsSource,requireUploadFlowHostScope,applyUploadFlowHostFirestoreSettings} from '../tools/package6-upload-flow-runtime-host-scope.mjs';
const denied={message:'P6_UPLOAD_HOST_SCOPE_DENIED'};
function fixture(change=()=>{}){
  const environment=env(),calls=[];
  class Firestore{
    constructor(){this._projectId='pal-safety-hub-staging';this._databaseId='(default)';this._settingsFrozen=false;this._settings={port:8443};}
    settings(options){calls.push({...options});this._settings={...this._settings,...options,servicePath:'127.0.0.1'};delete this._settings.host;this._settingsFrozen=true;return change(this,environment);}
  }
  const db=new Firestore();return {db,FirestoreType:Firestore,env:environment,calls,apply(){return applyUploadFlowHostFirestoreSettings({db:this.db,FirestoreType:this.FirestoreType,env:this.env});}};
}
test('exact retained source supports both Storage override paths and one-time applied Firestore settings',()=>{
  const result=inspectUploadFlowHostSettingsSource();assert.equal(result.sources.length,3);assert.equal(result.adminStorageAliasCanMutateEnvironment,true);assert.equal(result.executionReady,false);
  assert.throws(()=>inspectUploadFlowHostSettingsSource(path=>{const bytes=fs.readFileSync(path);return Buffer.concat([bytes,Buffer.from('\n')]);}),denied);
});
test('Storage aliases, credentials, proxies and accessors refuse BEFORE settings invocation without reporting values',()=>{
  for(const key of ['STORAGE_EMULATOR_HOST','FIREBASE_STORAGE_EMULATOR_HOST','GOOGLE_APPLICATION_CREDENTIALS','NODE_OPTIONS','http_proxy']){
    const f=fixture();f.env[key]='PRIVATE do-not-print';assert.throws(()=>f.apply(),denied);assert.deepEqual(f.calls,[]);
  }
  const f=fixture();let reads=0;Object.defineProperty(f.env,'FIREBASE_STORAGE_EMULATOR_HOST',{get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>requireUploadFlowHostScope(f.env),denied);assert.equal(reads,0);
  for(const value of ['',false,0,undefined,null]){const g=fixture();g.env.STORAGE_EMULATOR_HOST=value;assert.throws(()=>g.apply(),denied);assert.equal(g.calls.length,0);}
});
test('same typed new client receives explicit port and normalized tuple; settings lock is not runtime qualification',()=>{
  const f=fixture(),result=f.apply();assert.equal(f.calls.length,1);assert.equal(f.calls[0].port,8095);assert.equal(f.db._settings.port,8095);
  assert.equal(result.servicePath,'127.0.0.1');assert.equal(result.transportVerified,false);assert.equal(result.nativeQualified,false);
  assert.throws(()=>f.apply(),denied);assert.equal(f.calls.length,1);
});
test('wrong identity, own settings override, or already initialized client deny before dispatch',()=>{
  for(const mutate of [f=>{f.db._projectId='demo-not-staging';},f=>{f.db._databaseId='other';},f=>{f.db._settingsFrozen=true;},
    f=>{f.db.settings=()=>assert.fail('foreign settings');},f=>{f.FirestoreType=class Other{};}]){
    const f=fixture();mutate(f);assert.throws(()=>f.apply(),denied);assert.equal(f.calls.length,0);
  }
});
test('environment or normalized tuple changes at the settings boundary refuse publication',()=>{
  for(const change of [(db,e)=>{e.FIREBASE_STORAGE_EMULATOR_HOST='PRIVATE override';},db=>{db._settings.port=8443;},
    db=>{db._settings.host='127.0.0.1:8095';},db=>{db._settings.preferRest=true;}]){
    const f=fixture(change);assert.throws(()=>f.apply(),denied);assert.equal(f.calls.length,1);
  }
});
test('thrown private errors, async and malformed settings returns remain fixed denials',async()=>{
  for(const change of [()=>{throw Error('PRIVATE provider detail');},()=>true,()=>Promise.reject(Error('PRIVATE async'))]){
    const f=fixture(change);assert.throws(()=>f.apply(),denied);assert.equal(f.calls.length,1);
  }
  await new Promise(resolve=>setImmediate(resolve));
});
test('options accessors never execute and uncertain settings calls cannot reenter or retry',()=>{
  const f=fixture();let getters=0;const options={FirestoreType:f.FirestoreType,env:f.env};
  Object.defineProperty(options,'db',{enumerable:true,get(){getters++;throw Error('PRIVATE options');}});
  assert.throws(()=>applyUploadFlowHostFirestoreSettings(options),denied);assert.equal(getters,0);assert.equal(f.calls.length,0);
  const g=fixture();let calls=0;g.FirestoreType.prototype.settings=function(){calls++;assert.throws(()=>g.apply(),denied);throw Error('PRIVATE interrupted');};
  assert.throws(()=>g.apply(),denied);assert.throws(()=>g.apply(),denied);assert.equal(calls,1);
  const h=fixture(),original=h.FirestoreType.prototype.settings;
  h.FirestoreType.prototype.settings=function(options){assert.throws(()=>h.apply(),denied);return original.call(this,options);};
  assert.throws(()=>h.apply(),denied);assert.equal(h.calls.length,1); // Caught reentry still poisons outer publication.
});
