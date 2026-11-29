import test from 'node:test';
import assert from 'node:assert/strict';
import {createP6StorageMetadataCommandPort as create} from '../tools/package6-storage-metadata-command-port.mjs';
import {P6_METADATA_SESSION_COMMANDS as C,runP6StorageMetadataWorker} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {createP6StorageMetadataSessionEnvironment as environment} from '../tools/package6-storage-metadata-session-environment.mjs';
const secret='SYNTHETIC_MEMORY_ONLY_TOKEN';
const good=stdout=>({stdout,stderrBytes:0,exitCode:0,signalCode:null,closed:true});
const denied=promise=>assert.rejects(promise,/^Error: P6_METADATA_COMMAND_DENIED$/);
function fixture(execute){
  const controller=new AbortController(),calls=[];
  const port=create({signal:controller.signal,execute:async spec=>{calls.push(spec);return execute?execute(spec,calls.length,controller):good(calls.length===1?'jvpanettiere@gmail.com\n':calls.length===2?'pal-safety-hub-staging\n':secret+'\n');}});
  return {controller,calls,port};
}
test('actual worker composes exact three command bindings then synthetic metadata, without token publication',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);let requests=0;
  const result=await runP6StorageMetadataWorker({signal:f.controller.signal,sessionCommand:f.port,request:async()=>{
    const value=++requests===1?{name:'projects/123',projectId:'pal-safety-hub-staging',state:'ACTIVE'}:{items:[]};let done=false;
    return {status:200,body:{getReader:()=>({read:async()=>done?{done:true}:(done=true,{done:false,value:Buffer.from(JSON.stringify(value))}),cancel:async()=>{},releaseLock(){}})}};
  }});
  assert.equal(requests,2);assert.equal(result.metadataReads,2);assert.equal(JSON.stringify(result).includes(secret),false);
  assert.deepEqual(f.calls.map(x=>x.argv),Object.values(C));
  for(const spec of f.calls){assert.equal(spec.executable,'/usr/lib/google-cloud-sdk/bin/gcloud');assert.equal(spec.cwd,'/home/jvpanettiere');assert.deepEqual(spec.env,environment());assert.equal(Object.getPrototypeOf(spec.env),null);assert.ok(Object.isFrozen(spec)&&Object.isFrozen(spec.env)&&Object.isFrozen(spec.argv));assert.equal(spec.signal,f.controller.signal);assert.equal(spec.stdoutBytes,4096);assert.equal(spec.stderrBytes,4096);assert.equal(JSON.stringify(spec).includes(secret),false);}
  assert.notEqual(f.calls[0].env,f.calls[1].env);await denied(f.port(C.token));assert.equal(f.calls.length,3);
});
test('wrong order, mutable copies, extra arguments and replay deny with sticky no-dispatch',async()=>{
  for(const args of [C.project,C.token,[...C.account],undefined,new Proxy([],{get(){throw Error(secret);}})]){
    const f=fixture();await denied(f.port(args));await denied(f.port(C.account));assert.equal(f.calls.length,0);
  }
  const f=fixture();await f.port(C.account);await denied(f.port(C.account));await denied(f.port(C.project));assert.equal(f.calls.length,1);
  const extra=fixture();await denied(extra.port(C.account,secret));assert.equal(extra.calls.length,0);
});
test('each command rejects malformed, failed, stderr, unclosed and oversized receipts without next dispatch',async()=>{
  const bad=[null,{}, {...good('x'),extra:secret},good(null),good('é'.repeat(2049)),{...good('x'),stderrBytes:1},{...good('x'),exitCode:1},{...good('x'),signalCode:'SIGTERM'},{...good('x'),closed:false}];
  for(const stage of [1,2,3])for(const receipt of bad){const f=fixture((spec,n)=>n===stage?receipt:good('x'));
    for(let i=0;i<stage-1;i++)await f.port(Object.values(C)[i]);await denied(f.port(Object.values(C)[stage-1]));await denied(f.port(C.token));assert.equal(f.calls.length,stage);
  }
  const f=fixture(()=>good('x'.repeat(4096)));assert.equal((await f.port(C.account)).length,4096);
});
test('abort before dispatch, after await or during receipt inspection rejects late results',async()=>{
  const early=fixture();early.controller.abort();await denied(early.port(C.account));assert.equal(early.calls.length,0);
  for(const kind of ['await','inspect']){const f=fixture((spec,n,controller)=>{
    if(kind==='await'){controller.abort();return good(secret);}
    return new Proxy(good(secret),{getOwnPropertyDescriptor(target,key){controller.abort();return Reflect.getOwnPropertyDescriptor(target,key);}});
  });await denied(f.port(C.account));await denied(f.port(C.project));assert.equal(f.calls.length,1);}
});
test('concurrent, provider and receipt reentry remain sticky and cannot unlock outer operation',async()=>{
  for(const kind of ['pending','provider','receipt']){let nested,release,port;
    const gate=new Promise(resolve=>{release=resolve;});
    const f=fixture(async()=>{
      if(kind==='pending')await gate;
      if(kind==='provider')nested=port(C.project).catch(e=>e.message);
      if(kind==='receipt')return new Proxy(good(secret),{getOwnPropertyDescriptor(target,key){nested??=port(C.project).catch(e=>e.message);return Reflect.getOwnPropertyDescriptor(target,key);}});
      return good(secret);
    });port=f.port;const first=port(C.account);
    if(kind==='pending'){await denied(port(C.project));release();}
    await denied(first);if(nested)assert.equal(await nested,'P6_METADATA_COMMAND_DENIED');await denied(port(C.project));assert.equal(f.calls.length,1);
  }
});
test('input/accessor and provider errors are fixed, never read raw secret properties',async()=>{
  let reads=0;const signal=new AbortController().signal;
  assert.throws(()=>create({signal, get execute(){reads++;throw Error(secret);}}),/^Error: P6_METADATA_COMMAND_INPUT$/);
  for(const value of [null,{}, {execute:async()=>{},signal:{aborted:false}}, {execute:async()=>{},signal,extra:true}])assert.throws(()=>create(value),/^Error: P6_METADATA_COMMAND_INPUT$/);
  const f=fixture(()=>{throw {get message(){reads++;throw Error(secret);}};});await denied(f.port(C.account));assert.equal(reads,0);assert.equal(f.calls.length,1);
  const g=fixture(()=>Object.defineProperty(good(secret),'stdout',{get(){reads++;throw 0;}}));await denied(g.port(C.account));assert.equal(reads,0);
});
