import test from 'node:test';
import assert from 'node:assert/strict';
import {buildUploadFlowWitnessSource} from '../tools/package6-upload-flow-runtime-witness-source.mjs';
function load(){const built=buildUploadFlowWitnessSource();
  const source=built.source.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,'');
  return {built,install:new Function('assert',source+'\nreturn installUploadFlowCommitWitness;')(assert)};
}
const environment=()=>({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'});
function fixture(){
  const database='projects/pal-safety-hub-staging/databases/(default)',path='sensitiveIntakeVaults/synthetic';
  const request={database,writes:[{update:{name:database+'/documents/'+path,fields:{}},updateTransforms:[{fieldPath:'updatedAt',setToServerValue:'REQUEST_TIME'}]}]};
  const response={commitTime:{seconds:1000,nanos:123000},writeResults:[{updateTime:{seconds:1000,nanos:123000},transformResults:[{timestampValue:{seconds:1000,nanos:0}}]}]};
  let calls=0;class Db{constructor(){this.projectId='pal-safety-hub-staging';}async request(){calls++;return response;}}
  return {db:new Db(),request,response,path,calls:()=>calls,ports:{env:environment(),allowed:p=>p===path,fromProto:p=>({seconds:p.seconds,nanoseconds:p.nanos})}};
}

test('derived exact upload observer preserves writing response identity association and zero-write replay without ownership',async()=>{
  const {built,install}=load(),f=fixture(),observer=install(f.db,f.ports);
  assert.equal(built.manifest.maxRequestWrites,3);assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.cleanupReady,false);
  observer.begin();assert.equal(await f.db.request('commit',f.request),f.response);const receipt=observer.take();
  assert.equal(receipt.writes[0].path,f.path);assert.deepEqual(receipt.writes[0].updateTime,{seconds:1000,nanoseconds:123000});
  assert.equal(observer.diagnostic().association.requestWrites,1);observer.cancel();
  f.request.writes=[];f.request.transaction=Buffer.from('SYNTHETIC');f.response.writeResults=[];delete f.response.commitTime;
  observer.begin();assert.equal(await f.db.request('commit',f.request),f.response);assert.equal(observer.take(),null);
  assert.deepEqual(observer.diagnostic().association,{scope:2,request:2,requestWrites:0,transaction:true});observer.cancel();assert.equal(f.calls(),2);
});

test('upload-specific namespace scope refuses wrong host override project or unsafe request before a native-shaped dispatch',async()=>{
  const {install}=load();
  for(const mutate of [f=>f.ports.env.FIRESTORE_EMULATOR_HOST='remote:8095',f=>f.ports.env.GCLOUD_PROJECT='demo-other',
    f=>delete f.ports.env.PAL_APPROVED_P6_UPLOAD_FLOW,f=>f.ports.env.NODE_OPTIONS='private',f=>f.db.projectId='other']){
    const f=fixture();mutate(f);assert.throws(()=>install(f.db,f.ports));assert.equal(Object.hasOwn(f.db,'request'),false);assert.equal(f.calls(),0);
  }
  for(const mutate of [f=>f.request.database='projects/demo-pal-package6-payroll-flow/databases/(default)',
    f=>f.request.writes[0].update.name+='other',f=>f.request.writes=Array(4).fill(f.request.writes[0])]){
    const f=fixture(),observer=install(f.db,f.ports);mutate(f);observer.begin();await assert.rejects(f.db.request('commit',f.request));assert.equal(f.calls(),0);observer.cancel();
  }
});

test('writing field failures remain assertion-specific and do not gain a receipt or a successful response',async()=>{
  const {install}=load();
  for(const [mutate,phase]of [[f=>delete f.response.commitTime,'RESPONSE_COMMIT_TIME'],[f=>f.response.writeResults=[],'RESPONSE_RESULTS_COUNT'],
    [f=>delete f.response.writeResults[0].updateTime,'WRITE_RESULT'],[f=>f.response.writeResults[0].transformResults=[],'WRITE_RESULT']]){
    const f=fixture(),observer=install(f.db,f.ports);mutate(f);observer.begin();await assert.rejects(f.db.request('commit',f.request));
    assert.equal(observer.diagnostic().phase,phase);assert.equal(observer.take(),null);observer.cancel();assert.equal(f.calls(),1);
  }
  assert.throws(()=>buildUploadFlowWitnessSource(()=>Buffer.from('changed reviewed source')),/SOURCE_DENIED/);
});
