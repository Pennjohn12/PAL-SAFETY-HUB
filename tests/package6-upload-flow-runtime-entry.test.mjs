import test from 'node:test';
import assert from 'node:assert/strict';
import {createUploadFlowFixtureAssembly,observeUploadFlowFixtureHostRoute} from '../tools/package6-upload-flow-runtime-entry.mjs';
function fixture(){
  class Timestamp{constructor(seconds,nanoseconds){Object.assign(this,{seconds,nanoseconds});}static fromDate(date){const value=+date,seconds=Math.floor(value/1000);return new Timestamp(seconds,(value-seconds*1000)*1000000);}}
  const rows=[],events=[];let calls=0;
  class Db{constructor(){this.projectId='pal-safety-hub-staging';}request(){calls++;assert.fail('No backend call admitted by this entry-construction test');}}
  const ports={owner:'p6upload-'+'b'.repeat(32),nowMillis:Date.now(),Timestamp,db:new Db(),
    env:{GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'},
    fromProto:value=>new Timestamp(Number(value.seconds),Number(value.nanos)),isServerTimestamp:()=>false,isIncrement:()=>false,isDelete:()=>false,
    io:{openSync:(_path,mode,permissions)=>{events.push('open');assert.equal(mode,'wx');assert.equal(permissions,0o600);return 11;},
      writeSync:(_fd,bytes)=>{events.push('write');rows.push(bytes.toString());return bytes.length;},fsyncSync:()=>events.push('sync'),closeSync:()=>events.push('close')}};
  return {ports,events,rows,calls:()=>calls};
}
test('real fixture entry constructs the reviewed assembly with injected IO only and no backend dispatch',()=>{
  const f=fixture(),assembly=createUploadFlowFixtureAssembly(f.ports);assert.deepEqual(f.events,['open','write','sync']);assert.equal(f.calls(),0);
  assert.equal(f.rows.length,1);assert.equal(JSON.parse(f.rows[0]).scope,'P6_UPLOAD_FLOW_PLANNED_ONLY');
  assert.equal(assembly.diagnostic().executionReady,false);assert.equal(assembly.diagnostic().ownershipQualified,false);
  assert.equal(assembly.diagnostic().objects.phase,'NEW');assert.equal(typeof assembly.cleanupFixture,'function');assembly.close();assert.equal(f.events.at(-1),'close');
});
test('entry retains exact scope denial before journal construction and denies operations after close',async()=>{
  const f=fixture();f.ports.env.FIRESTORE_EMULATOR_HOST='remote.invalid:8095';assert.throws(()=>createUploadFlowFixtureAssembly(f.ports),/CREATE_FAILED/);assert.deepEqual(f.events,[]);assert.equal(f.calls(),0);
  const g=fixture(),assembly=createUploadFlowFixtureAssembly(g.ports);assembly.close();await assert.rejects(assembly.seed(),/CLOSED/);assert.equal(g.calls(),0);
});
test('caller cannot substitute generated source or compilation imports through extra port fields',()=>{
  const f=fixture();let sourceReads=0;Object.defineProperty(f.ports,'source',{get(){sourceReads++;throw Error('caller source must never execute');}});
  f.ports.bindUploadFlowOwnedDelete=()=>assert.fail('Caller import replacement must not run');
  const assembly=createUploadFlowFixtureAssembly(f.ports);assert.equal(sourceReads,0);assert.equal(f.calls(),0);assert.equal(assembly.diagnostic().cleanupComplete,false);assembly.close();
});
test('required ports are captured once without getters and route observation cannot target a decoy client',()=>{
  const f=fixture();let getters=0;Object.defineProperty(f.ports,'db',{enumerable:true,get(){getters++;throw Error('PRIVATE decoy');}});
  assert.throws(()=>createUploadFlowFixtureAssembly(f.ports),/PORTS_DENIED/);assert.equal(getters,0);assert.deepEqual(f.events,[]);
  const g=fixture(),db=g.ports.db,Type=Object.getPrototypeOf(db).constructor;
  Object.assign(db,{_settingsFrozen:true,_projectId:'pal-safety-hub-staging',_databaseId:'(default)',_settings:{projectId:'pal-safety-hub-staging',databaseId:'(default)',servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false}});
  const assembly=createUploadFlowFixtureAssembly(g.ports);g.ports.db={unrelated:true};
  assert.equal(observeUploadFlowFixtureHostRoute(assembly,Type).observationOnly,true);
  db._settings.port=8443;assert.throws(()=>observeUploadFlowFixtureHostRoute(assembly,Type),/ROUTE_DENIED/);
  assert.throws(()=>observeUploadFlowFixtureHostRoute({...assembly},Type),/CONTEXT_DENIED/);assembly.close();
});
