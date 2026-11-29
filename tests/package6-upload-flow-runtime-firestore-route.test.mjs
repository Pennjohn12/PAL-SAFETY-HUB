import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectUploadFlowFirestoreRouteSource,observeUploadFlowFirestoreRoute} from '../tools/package6-upload-flow-runtime-firestore-route.mjs';
function fixture(){class Firestore{}const db=new Firestore();Object.assign(db,{_settingsFrozen:true,_projectId:'pal-safety-hub-staging',_databaseId:'(default)',
  _settings:{projectId:'pal-safety-hub-staging',databaseId:'(default)',servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false}});
  return {db,FirestoreType:Firestore,env:{GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095'}};}
test('retained SDK source supports applied-route observation rather than an environment-only host claim',()=>{
  const source=inspectUploadFlowFirestoreRouteSource();assert.equal(source.existingPortCanRemain,true);assert.equal(source.hostRemovedAfterNormalization,true);assert.equal(source.nativeQualified,false);
  assert.throws(()=>inspectUploadFlowFirestoreRouteSource(()=>Buffer.from('changed')),/ROUTE_DENIED/);
});
test('exact observed normalized route yields only a non-authoritative minimized tuple',()=>{
  const f=fixture();Object.defineProperty(f.db._settings,'credentials',{get(){assert.fail('credentials must not be read');}});
  Object.defineProperty(f.db._settings,'customHeaders',{get(){assert.fail('headers must not be read');}});
  const observed=observeUploadFlowFirestoreRoute(f);assert.equal(observed.port,8095);assert.equal(observed.observationOnly,true);assert.equal(observed.transportVerified,false);assert.equal(observed.executionReady,false);
  assert.equal(Object.hasOwn(observed,'credentials'),false);assert.equal(Object.hasOwn(observed,'customHeaders'),false);
});
test('correct emulator environment cannot hide wrong applied port endpoint database TLS or REST settings',()=>{
  for(const change of [f=>f.db._settings.port=8443,f=>f.db._settings.servicePath='firestore.googleapis.com',f=>f.db._settings.ssl=true,
    f=>delete f.db._settings.preferRest,f=>f.db._settings.preferRest=true,f=>f.db._settingsFrozen=false,f=>f.db._databaseId='other',
    f=>f.db._settings.host='127.0.0.1:8095',f=>f.db._settings.apiEndpoint='127.0.0.1',f=>f.env.FIRESTORE_EMULATOR_HOST='localhost:8095',f=>f.FirestoreType=class Other{}]){
    const f=fixture();change(f);assert.throws(()=>observeUploadFlowFirestoreRoute(f),/ROUTE_DENIED/);
  }
});
test('accessor and reflection errors in selected routing fields are fixed denials without getter evaluation',()=>{
  const f=fixture();let reads=0;Object.defineProperty(f.db._settings,'port',{get(){reads++;throw Error('PRIVATE route getter');}});
  assert.throws(()=>observeUploadFlowFirestoreRoute(f),error=>error.message==='P6_UPLOAD_FIRESTORE_ROUTE_DENIED');assert.equal(reads,0);
  const g=fixture();g.db=new Proxy(g.db,{getPrototypeOf(){throw Error('PRIVATE reflection');}});
  assert.throws(()=>observeUploadFlowFirestoreRoute(g),error=>error.message==='P6_UPLOAD_FIRESTORE_ROUTE_DENIED');
});
