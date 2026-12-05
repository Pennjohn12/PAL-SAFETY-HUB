import test from 'node:test';
import assert from 'node:assert/strict';
import {collectP6StorageTargetMetadata,P6_STORAGE_METADATA_SCOPE} from '../tools/package6-storage-target-metadata.mjs';
const project={name:'projects/123456789',projectId:'pal-safety-hub-staging',state:'ACTIVE'};
const bucket={name:'pal-p6-synthetic-test',projectNumber:'123456789',location:'US-CENTRAL1',iamConfiguration:{uniformBucketLevelAccess:{enabled:true},publicAccessPrevention:'enforced'},versioning:{enabled:true},defaultEventBasedHold:false,retentionPolicy:{retentionPeriod:'86400',isLocked:true}};
function response(data,status=200){const bytes=Buffer.from(JSON.stringify(data));let used=false;return {status,body:{getReader:()=>({read:async()=>used?{done:true}:(used=true,{done:false,value:bytes}),cancel:async()=>{},releaseLock(){}}),cancel:async()=>{}}};}
function fixture({p=project,b={items:[bucket]},status=200,signal={aborted:false},after}={}){const calls=[];return {calls,ports:{token:'synthetic-token-not-real',signal,request:async(url,options)=>{calls.push({url,options});after?.(calls.length);return response(calls.length===1?p:b,status);}}};}
test('two fixed metadata GETs bind project number and report bucket metadata without choosing or authorizing writes',async()=>{
  const f=fixture(),result=await collectP6StorageTargetMetadata(f.ports);assert.equal(result.metadataReads,2);assert.equal(result.targetSelected,false);assert.equal(result.writeAuthorized,false);assert.equal(result.cleanupAuthorized,false);assert.equal(result.executionReady,false);
  assert.deepEqual(f.calls.map(row=>row.url),P6_STORAGE_METADATA_SCOPE.urls);assert.equal(result.buckets[0].uniformBucketLevelAccess,true);
  for(const row of f.calls){assert.equal(row.options.method,'GET');assert.equal(row.options.redirect,'error');assert.equal(row.url.includes(f.ports.token),false);}
  for(const key of ['deadlineEnforced','cancellationBounded','independentClosureVerified']){assert.equal(result[key],false);assert.equal(P6_STORAGE_METADATA_SCOPE[key],false);}
  assert.equal(JSON.stringify(result).includes(f.ports.token),false);
});
test('entry null accessors and proxy failures stay inside fixed-error boundary without invoking input getters',async()=>{
  let getters=0;
  for(const input of [undefined,null,{get token(){getters++;throw Error('PRIVATE input');},request:()=>{},signal:{}},
    new Proxy({},{getPrototypeOf(){throw Error('PRIVATE proxy');}})]){
    await assert.rejects(collectP6StorageTargetMetadata(input),error=>/^P6_STORAGE_METADATA_SCOPE_(RESPONSE_SHAPE|UNAVAILABLE)$/.test(error.message));
  }
  assert.equal(getters,0);
});
test('wrong inactive project denies before Storage, foreign duplicate buckets and bad response fields remain denied',async()=>{
  for(const p of [{...project,projectId:'production'},{...project,state:'DELETE_REQUESTED'}]){const f=fixture({p});await assert.rejects(collectP6StorageTargetMetadata(f.ports),/PROJECT_MISMATCH/);assert.equal(f.calls.length,1);}
  for(const items of [[{...bucket,projectNumber:'999'}],[bucket,bucket],[{...bucket,versioning:{enabled:'yes'}}],[{...bucket,retentionPolicy:{retentionPeriod:'PRIVATE\n'}}]]){
    const f=fixture({b:{items}});await assert.rejects(collectP6StorageTargetMetadata(f.ports),/P6_STORAGE_METADATA_BUCKETS_/);assert.equal(f.calls.length,2);}
});
test('denial interruption and provider failure do not retry or expose provider errors',async()=>{
  const denied=fixture({status:403});await assert.rejects(collectP6StorageTargetMetadata(denied.ports),/HTTP_DENIED/);assert.equal(denied.calls.length,1);
  const signal={aborted:false},f=fixture({signal,after:()=>{signal.aborted=true;}});await assert.rejects(collectP6StorageTargetMetadata(f.ports),/DEADLINE/);assert.equal(f.calls.length,1);
  const g=fixture();g.ports.request=async()=>{throw Error('PRIVATE provider message');};await assert.rejects(collectP6StorageTargetMetadata(g.ports),error=>error.message==='P6_STORAGE_METADATA_PROJECT_UNAVAILABLE');
});
test('truncated bucket lists stay incomplete with zero pagination and no opaque token in evidence',async()=>{
  const f=fixture({b:{items:[bucket],nextPageToken:'opaque-private-page'}}),result=await collectP6StorageTargetMetadata(f.ports);
  assert.equal(result.incomplete,true);assert.equal(f.calls.length,2);assert.equal(JSON.stringify(result).includes('opaque-private-page'),false);
});
test('response caps malformed JSON and abort during stream consumption deny before next request',async()=>{
  for(const mode of ['oversized','malformed','abort']){const signal={aborted:false};let calls=0,cancelled=0;
    const request=async()=>{calls++;let done=false;return {status:200,body:{getReader:()=>({read:async()=>{
      if(done)return {done:true};done=true;if(mode==='abort')signal.aborted=true;
      return {done:false,value:mode==='oversized'?Buffer.alloc(65537):Buffer.from(mode==='malformed'?'{':JSON.stringify(project))};
    },cancel:async()=>{cancelled++;},releaseLock(){}})}};};
    await assert.rejects(collectP6StorageTargetMetadata({token:'synthetic-only',signal,request}),error=>error.message.startsWith('P6_STORAGE_METADATA_PROJECT_'));
    assert.equal(calls,1);assert.equal(cancelled,1);
  }
});
