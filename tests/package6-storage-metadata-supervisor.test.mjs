import test from 'node:test';
import assert from 'node:assert/strict';
import {superviseP6MetadataWorker,validateP6MetadataWorkerResult} from '../tools/package6-storage-metadata-supervisor.mjs';
const result={project:'pal-safety-hub-staging',projectNumber:'123',metadataReads:2,buckets:[],incomplete:false,
  targetSelected:false,writeAuthorized:false,cleanupAuthorized:false,deadlineEnforced:false,cancellationBounded:false,
  independentClosureVerified:false,executionReady:false,scope:'PROJECT_AND_BUCKET_METADATA_ONLY_NOT_CONTENTS_IAM_GRANTS_OR_WORKFLOW_ACCEPTANCE'};
function fixture(config={}){
  let time=0,events,scheduled,launches=0,absent=false,exitSent=false,closeSent=false,disposed=0;const signals=[];
  const ports={preflight:()=>true,now:()=>time,launch:e=>{launches++;events={...e,exit:c=>{exitSent=true;e.exit(c);},close:()=>{closeSent=true;e.close();}};const handle=Object.freeze({pid:123});e.owned(handle);return handle;},
    groupAbsent:()=>absent,signalOwned:(_h,s)=>{signals.push(s);return true;},
    observeOwned:()=>true,disposePipes:()=>{disposed++;},pipesClosed:()=>closeSent,
    schedule:f=>{scheduled=f;return 1;},cancel:()=>{},finalize:()=>{},...config};
  const promise=superviseP6MetadataWorker(ports);
  return {promise,signals,ports,get events(){return events;},get launches(){return launches;},
    get disposed(){return disposed;},step(ms=25){time+=ms;const f=scheduled;scheduled=undefined;f?.();},
    absent({exit=true,close=true}={}){absent=true;if(exit&&!exitSent)events?.exit(1);if(close&&!closeSent)events?.close();}};
}
test('complete projection accepted only after exit, drained pipes and independent group absence',async()=>{
  const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.close();f.step();
  f.events.exit(0);f.absent();f.step();const r=await f.promise;
  assert.equal(r.status,'OBSERVED');assert.equal(r.processGroupAbsent,true);assert.deepEqual(r.result,result);assert.equal(f.launches,1);
});
test('hung request deadline terminates once then kills once, independent absence closes without resend',async()=>{
  const f=fixture();f.step(45000);f.step(1000);f.absent();f.step();const r=await f.promise;
  assert.equal(r.primary,'WORKER_DEADLINE');assert.equal(r.closure,null);assert.equal(r.processGroupAbsent,true);
  assert.deepEqual(f.signals,['SIGTERM','SIGKILL']);assert.equal(f.launches,1);
});
test('unverified group exit preserves primary failure and separate closure error',async()=>{
  const f=fixture();f.events.error(Error('PRIVATE'));f.step();f.step(1000);f.step(1000);f.step(1000);f.step(1000);
  const r=await f.promise;assert.equal(r.primary,'WORKER_ERROR');assert.equal(r.closure,'GROUP_EXIT_UNVERIFIED');assert.equal(r.processGroupAbsent,false);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
});
test('output caps and raw stderr cannot escape result or fabricate success',async()=>{
  for(const mode of ['out','err','largeErr']){const f=fixture();
    if(mode==='out')f.events.stdout(Buffer.alloc(16385));else f.events.stderr(Buffer.alloc(mode==='err'?1:4097));
    f.step();f.absent();f.step();const r=await f.promise;assert.equal(r.result,null);assert.equal(r.primary,mode==='out'?'STDOUT_CAP':mode==='err'?'WORKER_STDERR':'STDERR_CAP');}
});
test('exited worker with hung stream is bounded and no result is credited',async()=>{
  const f=fixture();f.events.exit(0);f.step();f.step(1000);f.absent();f.step();
  assert.equal((await f.promise).primary,'STREAM_DRAIN');
});
test('malformed unknown sensitive fields wrong project and nonzero exits deny',async()=>{
  for(const data of [{...result,token:'PRIVATE'},{...result,project:'production'},{...result,writeAuthorized:true},null]){
    assert.throws(()=>validateP6MetadataWorkerResult(Buffer.from(JSON.stringify(data))));
    const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(data)));f.events.exit(0);f.events.close();f.absent();f.step();
    assert.equal((await f.promise).primary,'WORKER_PROTOCOL');
  }
  const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.exit(1);f.events.close();f.absent();f.step();assert.equal((await f.promise).primary,'WORKER_EXIT');
});
test('residual descendants cannot turn successful exit into success',async()=>{
  const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.exit(0);f.events.close();f.step();f.absent();f.step();
  const r=await f.promise;assert.equal(r.primary,'RESIDUAL_GROUP');assert.equal(r.result,null);
});
test('preflight denial has no launch, scheduler/clock failure cannot claim shutdown',async()=>{
  const denied=fixture({preflight:()=>false});assert.equal((await denied.promise).primary,'PREFLIGHT_OR_LAUNCH');assert.equal(denied.launches,0);
  for(const mode of ['schedule','clock']){let clockCalls=0;const f=fixture(mode==='schedule'?{schedule:()=>{throw Error('PRIVATE');}}:{now:()=>++clockCalls===1?0:NaN});
    if(mode==='clock')f.step();const r=await f.promise;assert.equal(r.closure,'SUPERVISION_UNAVAILABLE');assert.equal(r.processGroupAbsent,false);assert.deepEqual(f.signals,['SIGKILL']);}
});
test('late output ignored after completion; wrong bucket metadata and duplicate bucket names deny',async()=>{
  const row={name:'synthetic-test',projectNumber:'123',location:'US'};
  for(const buckets of [[{...row,secret:'PRIVATE'}],[row,row],[{...row,projectNumber:'456'}],[{...row,retentionPolicy:{retentionPeriod:'1',secret:'PRIVATE'}}]])assert.throws(()=>validateP6MetadataWorkerResult(Buffer.from(JSON.stringify({...result,buckets}))));
  const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.exit(0);f.events.close();f.absent();f.step();const r=await f.promise;
  f.events.stderr(Buffer.from('PRIVATE'));assert.equal(r.status,'OBSERVED');assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
});
test('ownership inspection and signal denials remain separate from the primary error',async()=>{
  for(const config of [{groupAbsent:()=>{throw Error('PRIVATE');}},{signalOwned:()=>false}]){
    const f=fixture(config);f.events.error();f.step();f.step(1000);f.step(1000);f.step(1000);f.step(1000);const r=await f.promise;
    assert.equal(r.primary,'WORKER_ERROR');assert.match(r.closure,/OWNERSHIP_OR_(INSPECTION|SIGNAL)/);assert.equal(r.status,'FAILED');
  }
});
test('host/timer closure failures cannot be silently credited and numeric project number denies',async()=>{
  assert.throws(()=>validateP6MetadataWorkerResult(Buffer.from(JSON.stringify({...result,projectNumber:123}))));
  for(const config of [{cancel:()=>{throw Error('PRIVATE');}},{finalize:()=>{throw Error('PRIVATE');}}]){
    const f=fixture(config);f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.exit(0);f.events.close();f.absent();f.step();
    const r=await f.promise;assert.equal(r.status,'FAILED');assert.match(r.closure,/^(TIMER|HOST)_CLOSURE$/);assert.equal(r.result,null);
  }
});
test('synchronous launch callback is retained and duplicate exits fail closed',async()=>{
  const f=fixture({launch:e=>{e.stdout(Buffer.from(JSON.stringify(result)));e.exit(0);e.exit(0);e.close();return {pid:123};}});
  f.absent();f.step();assert.equal((await f.promise).primary,'DUPLICATE_EXIT');
});
test('late successful exit cannot outrun deadline and output after close is refused',async()=>{
  for(const mode of ['deadline','late']){
    const f=fixture();f.events.stdout(Buffer.from(JSON.stringify(result)));f.events.exit(0);f.events.close();
    if(mode==='late')f.events.stdout(Buffer.from('PRIVATE'));f.absent();f.step(mode==='deadline'?45000:25);
    const r=await f.promise;assert.equal(r.primary,mode==='deadline'?'WORKER_DEADLINE':'LATE_OUTPUT');assert.equal(r.result,null);
  }
});
test('post-spawn setup throw retains published resource and bounded closure',async()=>{
  const handle={pid:123};let signalled;
  const f=fixture({launch:e=>{e.owned(handle);throw Error('PRIVATE setup');},signalOwned:(h,s)=>{assert.equal(h,handle);signalled=s;return true;},groupAbsent:()=>false});
  f.step(1000);f.step(1000);f.step(1000);f.step(1000);const r=await f.promise;
  assert.equal(r.primary,'PREFLIGHT_OR_LAUNCH');assert.equal(r.closure,'GROUP_EXIT_UNVERIFIED');assert.equal(signalled,'SIGKILL');
});
test('absent group does not credit hung pipes; disposal and closed verification remain separately bounded',async()=>{
  const f=fixture();f.events.error();f.step();f.absent({close:false});f.step();f.step(1000);f.step(1000);
  const r=await f.promise;assert.equal(r.primary,'WORKER_ERROR');assert.equal(r.closure,'PIPE_EXIT_UNVERIFIED');assert.equal(r.processGroupAbsent,true);assert.equal(f.disposed,1);
});
