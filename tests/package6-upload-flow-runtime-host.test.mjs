import test from 'node:test';
import assert from 'node:assert/strict';
import {createUploadAssemblyFixture,Stamp,SERVER,DELETE} from './helpers/package6-upload-runtime-fixture.mjs';
import {uploadProviderFixture} from './helpers/package6-upload-provider-fixture.mjs';
import {createUploadFlowFixtureHost} from '../tools/package6-upload-flow-runtime-host.mjs';
import {prepareUploadFlowRuntimePlan} from '../tools/package6-upload-flow-runtime-plan.mjs';
function fixture(hooks={}){
  const f=createUploadAssemblyFixture({allowDeletes:hooks.fullFlow===true}),plan=prepareUploadFlowRuntimePlan({owner:f.options.owner,nowMillis:f.options.nowMillis,Timestamp:Stamp}),
    p=uploadProviderFixture({assembly:{plan},allowCleanup:hooks.fullFlow===true,holdStream:hooks.holdStream}),events=[],registered=[];
  // Native-shaped SDK ports below never resolve/import SDKs. The pure plan does
  // not install a second witness on the same DB used by the actual host.
  const Firestore=Object.getPrototypeOf(f.db).constructor;f.db._settingsFrozen=false;
  Firestore.prototype.settings=function(options){events.push('settings');this._settings={...options,servicePath:'127.0.0.1'};delete this._settings.host;this._settingsFrozen=true;};
  f.db.terminate=async()=>{events.push('terminate');await hooks.terminate?.(p);if(hooks.terminateFails)throw Error('PRIVATE terminate');};
  Stamp.fromProto=value=>new Stamp(Number(value.seconds),Number(value.nanos));
  // Local SDK-shaped equality only: sentinel identity still drives the existing
  // fake DB's exact transform handling. Never patch native SDK objects.
  if(!Object.hasOwn(SERVER,'isEqual'))Object.defineProperty(SERVER,'isEqual',{value:other=>other===SERVER});
  if(!Object.hasOwn(DELETE,'isEqual'))Object.defineProperty(DELETE,'isEqual',{value:other=>other===DELETE});
  class FieldValue{static [Symbol.hasInstance](v){return v===SERVER||v===DELETE;}static serverTimestamp(){return SERVER;}static delete(){return DELETE;}static increment(){return {};}};class HttpsError extends Error{}
  const apps={getApps:()=>registered,initializeApp:(options)=>{events.push('app');Object.assign(p.app.options_,options);registered.push(p.app);hooks.app?.(p.app);return p.app;},
    deleteApp:async app=>{events.push('deleteApp');assert.equal(app,p.app);await hooks.deleteApp?.(p);if(hooks.deleteFails)throw Error('PRIVATE app');registered.splice(registered.indexOf(app),1);}};
  const sdk={apps,firestore:{getFirestore:app=>{assert.equal(app,p.app);events.push('getFirestore');return f.db;},Firestore,Timestamp:Stamp,FieldValue},
    storage:{getStorage:app=>{assert.equal(app,p.app);events.push('getStorage');hooks.storage?.(f);return p.provider;}},
    FileType:p.options.FileType,StorageType:p.options.StorageType,HttpsError};
  // Clear only fake journal arrays: one host attempt uses a new in-memory IO
  // object, never an existing file/root. Keep prior fake fixture separate.
  const lines=[],io={openSync:()=>{events.push('journalOpen');return 12;},writeSync:(_fd,b)=>{if(hooks.journalWriteFails)throw Error('PRIVATE journal write');lines.push(b.toString());return b.length;},
    fsyncSync:()=>{},closeSync:()=>{events.push('journalClose');if(hooks.journalCloseFails)throw Error('PRIVATE journal close');}};
  const options={sdk,syntheticCredential:Object.freeze({synthetic:true}),owner:f.options.owner,nowMillis:f.options.nowMillis,env:f.options.env,io,methods:p.methods};
  return {f,p,events,registered,options,lines,create:()=>createUploadFlowFixtureHost(options)};
}
test('actual host constructs entry/provider/driver in guarded order and closes only its owned fake resources once',async()=>{
  const g=fixture(),host=await g.create();assert.deepEqual(g.events,['app','getFirestore','settings','journalOpen','getStorage']);assert.equal(g.f.calls(),0);
  assert.equal(g.lines.length,1);assert.equal(host.driver.diagnostic().stage,'READY');assert.equal(host.diagnostic().executionReady,false);
  const pending=host.close();assert.equal(host.driver.diagnostic().closed,true);await assert.rejects(host.driver.seedAndCreate());
  const result=await pending;await host.close();assert.equal(result.independentShutdownVerified,false);assert.equal(g.registered.length,0);
  assert.deepEqual(g.events.slice(-3),['journalClose','terminate','deleteApp']);assert.equal(g.events.filter(v=>v==='deleteApp').length,1);
});
test('invalid Storage env alias refuses before even querying the SDK registry',async()=>{
  const g=fixture();g.options.env.FIREBASE_STORAGE_EMULATOR_HOST='';g.options.sdk.apps.getApps=()=>assert.fail('SDK registry must not run');
  await assert.rejects(g.create(),/PRIMARY_INPUT/);assert.deepEqual(g.events,[]);
});
test('provider-time environment drift retains primary phase and closes owned journal DB and app without data cleanup',async()=>{
  const g=fixture({storage:f=>{f.options.env.STORAGE_EMULATOR_HOST='PRIVATE drift';}});
  await assert.rejects(g.create(),/PRIMARY_STORAGE\|CLOSURE_RETURNED/);assert.equal(g.f.rows.size,0);assert.equal(g.f.calls(),0);
  assert.deepEqual(g.events.slice(-3),['journalClose','terminate','deleteApp']);assert.equal(g.registered.length,0);
});
test('primary construction failure and each close failure remain separate fixed sanitized fields',async()=>{
  const g=fixture({storage:()=>{throw Error('PRIVATE provider');},terminateFails:true,deleteFails:true});
  await assert.rejects(g.create(),{message:'P6_UPLOAD_HOST_PRIMARY_STORAGE|CLOSURE_DB_TERMINATE_APP_DELETE'});
  assert.equal(g.f.rows.size,0);assert.equal(g.registered.length,1);assert.equal(g.events.filter(v=>v==='deleteApp').length,1);
});
test('host option getters are not executed or leaked before admission',async()=>{
  const g=fixture();let reads=0;Object.defineProperty(g.options,'sdk',{enumerable:true,get(){reads++;throw Error('PRIVATE input');}});
  await assert.rejects(g.create(),/PRIMARY_INPUT/);assert.equal(reads,0);assert.deepEqual(g.events,[]);
});
test('foreign provider, client project and methods refuse before changing any retry setting',async()=>{
  for(const mutate of [g=>{g.p.provider.appInternal={foreign:true};},g=>{g.p.provider.storageClient.projectId='other-project';},
    g=>{g.p.provider.storageClient.request=()=>assert.fail('foreign method');},g=>{g.options.sdk.StorageType=class Other{};}]){
    const g=fixture();g.p.provider.storageClient.retryOptions.autoRetry=true;mutate(g);
    await assert.rejects(g.create(),/PRIMARY_STORAGE/);assert.equal(g.p.provider.storageClient.retryOptions.autoRetry,true);
    assert.equal(g.f.calls(),0);assert.equal(g.f.rows.size,0);assert.equal(g.registered.length,0);
  }
});
test('changed app credential or project refuses before Firestore or journal construction',async()=>{
  for(const app of [app=>{app.options_.credential={foreign:true};},app=>{app.options_.projectId='foreign-project';}]){
    const g=fixture({app});await assert.rejects(g.create(),/PRIMARY_APP/);assert.deepEqual(g.events,['app','deleteApp']);
    assert.equal(g.lines.length,0);assert.equal(g.f.calls(),0);assert.equal(g.registered.length,0);
  }
});
test('failed journal construction retains its nested close failure rather than claiming returned closure',async()=>{
  const g=fixture({journalWriteFails:true,journalCloseFails:true});
  await assert.rejects(g.create(),{message:'P6_UPLOAD_HOST_PRIMARY_ASSEMBLY|CLOSURE_ASSEMBLY_JOURNAL_CLOSE'});
  assert.deepEqual(g.events.slice(-3),['journalClose','terminate','deleteApp']);assert.equal(g.registered.length,0);assert.equal(g.f.calls(),0);
});
test('known successful construction-close and unknown constructor errors have distinct sanitized outcomes',async()=>{
  const g=fixture({journalWriteFails:true});await assert.rejects(g.create(),{message:'P6_UPLOAD_HOST_PRIMARY_ASSEMBLY|CLOSURE_RETURNED'});
  assert.equal(g.events.filter(v=>v==='journalClose').length,1);
  const h=fixture();let messageReads=0;h.options.sdk.firestore.Timestamp=class extends Stamp{
    static fromDate(){throw Object.create(null,{message:{get(){messageReads++;throw Error('PRIVATE message');}}});}
  };
  await assert.rejects(h.create(),{message:'P6_UPLOAD_HOST_PRIMARY_ASSEMBLY|CLOSURE_ASSEMBLY_CONSTRUCTION_CLOSE_UNCERTAIN'});
  assert.equal(messageReads,0);assert.equal(h.lines.length,0);assert.equal(h.registered.length,0);
});
test('fixed host run drives the actual assembled fixture once, checks both zero-write replays and closes before publishing',async()=>{
  const g=fixture({fullFlow:true}),host=await g.create(),result=await host.run();
  assert.equal(result.sequenceReturned,true);assert.equal(result.nativeQualified,false);assert.equal(result.independentShutdownVerified,false);
  assert.equal(g.f.rows.size,0);assert.equal(g.p.removed.size,2);assert.equal(g.lines.length,8);assert.equal(g.registered.length,0);
  assert.equal(host.diagnostic().runStage,'RETURNED');const calls=g.f.calls();await assert.rejects(host.run());assert.equal(g.f.calls(),calls);
});
test('run primary failure stops the sequence without initiating cleanup or resend and still closes owned clients',async()=>{
  const g=fixture({fullFlow:true}),host=await g.create();g.options.env.FIRESTORE_EMULATOR_HOST='PRIVATE drift';
  await assert.rejects(host.run(),/RUN_PRIMARY_SEED_CREATE/);assert.equal(g.f.calls(),0);assert.equal(g.p.removed.size,0);assert.equal(g.registered.length,0);
  await assert.rejects(host.run());assert.equal(g.p.calls.includes('save'),false);
});
test('completed modeled cleanup does not become a run success when owned client termination fails',async()=>{
  const g=fixture({fullFlow:true,terminateFails:true}),host=await g.create();
  await assert.rejects(host.run(),{message:'P6_UPLOAD_HOST_RUN_PRIMARY_NONE|CLOSURE_DB_TERMINATE'});
  assert.equal(g.f.rows.size,0);assert.equal(g.p.removed.size,2);assert.equal(g.registered.length,0);assert.equal(host.diagnostic().runStage,'CLEANUP_RETURNED');
});
test('close during the fixed run pending prefix preserves partial work and separate uncertain closure',async()=>{
  const g=fixture({fullFlow:true,holdStream:true}),host=await g.create(),running=host.run();
  for(let index=0;index<100&&g.p.rawStreams.length===0;index++)await Promise.resolve();
  assert.equal(g.p.rawStreams.length,1);const closing=host.close();await assert.rejects(closing,/CLOSE_FAILED/);
  await assert.rejects(running,/RUN_PRIMARY_FINALIZE/);assert.equal(g.f.rows.size,2);assert.equal(g.p.removed.size,0);assert.equal(g.registered.length,0);
});
test('retained late errors during either asynchronous client-close boundary prevent sequence success',async()=>{
  for(const key of ['terminate','deleteApp']){
    const g=fixture({fullFlow:true,[key]:async p=>{await Promise.resolve();p.rawStreams[0].emit('error',Error('PRIVATE late stream'));}}),host=await g.create();
    await assert.rejects(host.run(),{message:'P6_UPLOAD_HOST_RUN_PRIMARY_NONE|CLOSURE_STORAGE_RETAINED_UNSAFE'});
    assert.equal(g.f.rows.size,0);assert.equal(g.p.removed.size,2);assert.equal(g.registered.length,0);assert.notEqual(host.diagnostic().runStage,'RETURNED');
  }
});
test('late owned-readback errors after cleanup remain visible through the final close awaits',async()=>{
  const g=fixture({fullFlow:true,terminate:p=>p.rawStreams.at(-1).emit('error',Error('PRIVATE late readback'))}),host=await g.create();
  await assert.rejects(host.run(),{message:'P6_UPLOAD_HOST_RUN_PRIMARY_NONE|CLOSURE_ASSEMBLY_RETAINED_UNSAFE'});
});
test('late duplicate owned-delete replies after cleanup remain visible through the final close awaits',async()=>{
  let retained;const g=fixture({fullFlow:true,terminate:()=>retained(null,{},{})});
  const prototype=g.p.options.StorageType.prototype,original=prototype.request;
  prototype.request=function(raw,callback){if(raw.method==='DELETE')retained=callback;return original.call(this,raw,callback);};
  g.options.methods.storageRequest=prototype.request;const host=await g.create();
  await assert.rejects(host.run(),{message:'P6_UPLOAD_HOST_RUN_PRIMARY_NONE|CLOSURE_ASSEMBLY_RETAINED_UNSAFE'});
});
test('late owned-readback failure after preview stops the first destructive cleanup dispatch',async()=>{
  const g=fixture({fullFlow:true}),host=await g.create(),driver=host.driver;
  await driver.seedAndCreate();await driver.finalize();await driver.recordCleanScan();await driver.preview();
  g.p.rawStreams.at(-1).emit('error',Error('PRIVATE stale readback'));await assert.rejects(driver.cleanup());
  assert.equal(g.f.rows.size,5);assert.equal(g.p.removed.size,0);assert.equal(g.p.calls.includes('delete'),false);await host.close();
});
