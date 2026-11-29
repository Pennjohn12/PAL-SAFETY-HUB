import test from 'node:test';
import assert from 'node:assert/strict';
import {runP6StorageMetadataWorker,P6_METADATA_SESSION_COMMANDS} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {superviseP6MetadataWorker} from '../tools/package6-storage-metadata-supervisor.mjs';
const secret='SYNTHETIC_PRIVATE_TOKEN';
function response(data){let used=false;return {status:200,body:{getReader:()=>({read:async()=>used?{done:true}:(used=true,{done:false,value:Buffer.from(JSON.stringify(data))}),cancel:async()=>{},releaseLock(){}})}};}
function composition({hang=false}={}){
  const abort=new AbortController(),commands=[],requests=[],signals=[];let now=0,tick,events,worker,exited=false,closed=false,absent=false,release;
  const gate=new Promise(resolve=>{release=resolve;});
  const ports={preflight:()=>true,now:()=>now,launch(e){
    events=e;const handle=Object.freeze({pid:123});e.owned(handle);
    worker=runP6StorageMetadataWorker({signal:abort.signal,sessionCommand:async args=>{
      commands.push(args);if(hang)await gate;
      return args===P6_METADATA_SESSION_COMMANDS.account?'jvpanettiere@gmail.com\n':args===P6_METADATA_SESSION_COMMANDS.project?'pal-safety-hub-staging\n':secret+'\n';
    },request:async(url,options)=>{requests.push({url,options});return response(requests.length===1?
      {name:'projects/123',projectId:'pal-safety-hub-staging',state:'ACTIVE'}:{items:[],nextPageToken:secret});}})
      .then(result=>{e.stdout(Buffer.from(JSON.stringify(result)));exited=true;e.exit(0);},()=>{exited=true;e.exit(1);})
      .finally(()=>{closed=true;absent=true;e.close();});
    return handle;
  },observeOwned:()=>true,groupAbsent:()=>exited&&absent,
  signalOwned(_h,signal){signals.push(signal);abort.abort();release();return true;},
  disposePipes(){closed=true;},pipesClosed:()=>closed,
  schedule:f=>{tick=f;return 1;},cancel:()=>{},finalize:()=>{}};
  return {completion:superviseP6MetadataWorker(ports),commands,requests,signals,
    async drain(){await worker;},step(ms=25){now+=ms;const f=tick;tick=undefined;f?.();},get events(){return events;}};
}
test('actual worker and collector compose with supervisor; only projected metadata is published after owned closure',async()=>{
  const f=composition();await f.drain();f.step();const result=await f.completion;
  assert.equal(result.status,'OBSERVED');assert.equal(result.processGroupAbsent,true);
  assert.deepEqual(f.commands,Object.values(P6_METADATA_SESSION_COMMANDS));assert.equal(f.requests.length,2);
  assert.equal(result.result.incomplete,true);assert.equal(result.result.executionReady,false);
  assert.equal(JSON.stringify(result).includes(secret),false);assert.deepEqual(f.signals,[]);
});
test('supervisor deadline aborts pending actual worker; no further command RPC or false success',async()=>{
  const f=composition({hang:true});assert.equal(f.commands.length,1);f.step(45000);await f.drain();f.step();
  const result=await f.completion;assert.equal(result.primary,'WORKER_DEADLINE');assert.equal(result.closure,null);
  assert.equal(result.processGroupAbsent,true);assert.equal(result.result,null);assert.equal(f.commands.length,1);assert.equal(f.requests.length,0);
  assert.deepEqual(f.signals,['SIGTERM']);assert.equal(JSON.stringify(result).includes(secret),false);
});
