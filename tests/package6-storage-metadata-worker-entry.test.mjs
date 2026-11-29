import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createP6StorageMetadataWorkerEntry} from '../tools/package6-storage-metadata-worker-entry.mjs';
import {P6_METADATA_SESSION_COMMANDS as C} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {P6_STORAGE_METADATA_SCOPE as S} from '../tools/package6-storage-target-metadata.mjs';
import {validateP6MetadataWorkerResult,P6_METADATA_SUPERVISOR_LIMITS as L} from '../tools/package6-storage-metadata-supervisor.mjs';

const secret='SYNTHETIC_SECRET_NEVER_PUBLICATION';
const account='jvpanettiere@gmail.com';
function response(value){
  let used=false;
  return {status:200,body:{getReader:()=>({
    read:async()=>used?{done:true}:(used=true,{done:false,value:Buffer.from(JSON.stringify(value))}),
    cancel:async()=>{},releaseLock(){}
  })}};
}
function fixture(){
  const controller=new AbortController(),commands=[],requests=[],writes=[];
  const f={controller,commands,requests,writes};
  f.ports={signal:controller.signal,
    sessionCommand:async args=>{
      commands.push(args);
      return args===C.account?account+'\n':args===C.project?S.project+'\n':secret+'\n';
    },
    fetch:async(url,options)=>{
      requests.push({url,options});
      return response(requests.length===1?{name:'projects/123',projectId:S.project,state:'ACTIVE',private:secret}:
        {items:[{name:'synthetic-bucket',projectNumber:'123',location:'US',private:secret}],nextPageToken:secret});
    },
    write:bytes=>{writes.push(Buffer.from(bytes));return bytes.byteLength;}
  };
  return f;
}
async function denied(promise,attempted=false){
  await assert.rejects(promise,error=>{
    assert.equal(error.message,'P6_METADATA_ENTRY_DENIED');
    assert.equal(error.publicationAttempted,attempted);
    assert.ok(!String(error).includes(secret));return true;
  });
}

test('explicit one-use entry composes real worker/guard/validator and writes only one bounded projection',async()=>{
  const f=fixture(),start=createP6StorageMetadataWorkerEntry(f.ports);
  assert.equal(f.commands.length+f.requests.length+f.writes.length,0);
  const result=await start();
  assert.deepEqual(f.commands,[C.account,C.project,C.token]);
  assert.deepEqual(f.requests.map(row=>row.url),S.urls);
  assert.equal(f.writes.length,1);const bytes=f.writes[0];
  assert.ok(bytes.byteLength<=L.stdoutBytes);assert.equal(bytes.at(-1),10);
  assert.equal(bytes.toString().split('\n').length,2);
  assert.ok(!bytes.includes(Buffer.from(secret)));
  const parsed=validateP6MetadataWorkerResult(bytes);
  assert.equal(parsed.metadataReads,2);assert.equal(parsed.incomplete,true);
  for(const key of ['targetSelected','writeAuthorized','cleanupAuthorized','deadlineEnforced','cancellationBounded','independentClosureVerified','executionReady'])assert.equal(parsed[key],false);
  assert.deepEqual(result,{status:'OUTPUT_WRITTEN',bytes:bytes.length,executionReady:false});assert.ok(Object.isFrozen(result));
  await denied(start(),true);assert.equal(f.writes.length,1);assert.equal(f.commands.length,3);
});

test('constructor and invalid first start never invoke ports or permit a later retry',async()=>{
  const f=fixture();let getters=0;
  const accessor={...f.ports};Object.defineProperty(accessor,'write',{get(){getters++;throw Error(secret);}});
  for(const bad of [null,[],{...f.ports,extra:true},accessor,{...f.ports,signal:{aborted:false}},{...f.ports,write:null}])
    assert.throws(()=>createP6StorageMetadataWorkerEntry(bad),/^Error: P6_METADATA_ENTRY_INPUT$/);
  assert.equal(getters,0);
  const start=createP6StorageMetadataWorkerEntry(f.ports);await denied(start('unexpected'));await denied(start());
  assert.equal(f.commands.length+f.requests.length+f.writes.length,0);
});

test('wrong identity or provider failure never reaches publication and raw error properties are unread',async()=>{
  for(const mode of ['account','project','command-error','fetch-error','malformed']){
    const f=fixture(),command=f.ports.sessionCommand,fetch=f.ports.fetch;let getters=0;
    const raw={get message(){getters++;throw Error(secret);},get safeCode(){getters++;throw Error(secret);}};
    f.ports.sessionCommand=async args=>{
      const value=await command(args);
      if(mode==='account'&&args===C.account)return 'other@example.invalid';
      if(mode==='project'&&args===C.project)return 'wrong-project';
      if(mode==='command-error')throw raw;return value;
    };
    f.ports.fetch=async(...args)=>{const value=await fetch(...args);if(mode==='fetch-error')throw raw;if(mode==='malformed')return response({secret});return value;};
    const start=createP6StorageMetadataWorkerEntry(f.ports);await denied(start());await denied(start());
    assert.equal(f.writes.length,0,mode);assert.equal(getters,0,mode);
    if(mode==='account')assert.equal(f.commands.length,1);
    if(mode==='project')assert.equal(f.commands.length,2);
  }
});

test('cancellation before start or on delayed command/fetch/body completion never publishes',async()=>{
  for(const mode of ['before','command','fetch','body','cancel-body']){
    const f=fixture(),command=f.ports.sessionCommand,fetch=f.ports.fetch;
    if(mode==='before')f.controller.abort();
    f.ports.sessionCommand=async args=>{const value=await command(args);if(mode==='command'&&args===C.token)f.controller.abort();return value;};
    f.ports.fetch=async(...args)=>{
      const value=await fetch(...args);if(mode==='fetch'&&f.requests.length===2)f.controller.abort();
      if(['body','cancel-body'].includes(mode)&&f.requests.length===2){
        const get=value.body.getReader;value.body.getReader=()=>{const reader=get();const key=mode==='body'?'read':'cancel',old=reader[key];
          reader[key]=async()=>{const result=await old();f.controller.abort();return result;};return reader;};
      }
      return value;
    };
    await denied(createP6StorageMetadataWorkerEntry(f.ports)());assert.equal(f.writes.length,0,mode);
    if(mode==='before')assert.equal(f.commands.length,0);
  }
});

test('reentry from command or fetch poisons the original invocation without another dispatch',async()=>{
  for(const mode of ['command','fetch']){
    const f=fixture(),command=f.ports.sessionCommand,fetch=f.ports.fetch;let start,nested;
    f.ports.sessionCommand=async args=>{const value=await command(args);if(mode==='command')nested=start().catch(error=>error);return value;};
    f.ports.fetch=async(...args)=>{const value=await fetch(...args);if(mode==='fetch')nested=start().catch(error=>error);return value;};
    start=createP6StorageMetadataWorkerEntry(f.ports);await denied(start());assert.equal((await nested).message,'P6_METADATA_ENTRY_DENIED');
    assert.equal(f.writes.length,0);assert.equal(f.commands.length,mode==='command'?1:3);assert.equal(f.requests.length,mode==='command'?0:1);
  }
});

test('short throwing asynchronous mutated reentrant and cancelled publication never succeeds or writes twice',async()=>{
  for(const mode of ['short','throw','async','async-rejected','thenable','mutated','equals-spoof','accessor-spoof','pool-alias','reentry','abort','abort-async-rejected']){
    const f=fixture();let start,nested,getters=0;
    f.ports.write=bytes=>{
      f.writes.push(Buffer.from(bytes));
      if(mode==='short')return bytes.length-1;
      if(mode==='throw')throw {get message(){getters++;throw Error(secret);}};
      if(mode==='async')return Promise.resolve(bytes.length);
      if(mode==='async-rejected'||mode==='abort-async-rejected'){
        if(mode==='abort-async-rejected')f.controller.abort();
        return Promise.reject(Error(secret));
      }
      if(mode==='thenable')return {get then(){getters++;throw Error(secret);}};
      if(mode==='mutated')bytes[0]=0;
      if(mode==='equals-spoof'){bytes[0]=0;bytes.equals=()=>true;}
      if(mode==='accessor-spoof'){
        bytes[0]=0;
        for(const key of ['byteLength','equals'])Object.defineProperty(bytes,key,{get(){getters++;throw Error(secret);}});
      }
      if(mode==='pool-alias'){
        const expected=new Uint8Array(bytes),pool=new Uint8Array(bytes.buffer);
        // Mutate every identical copy reachable through the writer's pool,
        // including a vulnerable verification snapshot in a sibling slice.
        for(let start=0;start<=pool.length-expected.length;start++){
          if(expected.every((value,index)=>pool[start+index]===value))pool[start]^=255;
        }
      }
      if(mode==='reentry')nested=start().catch(error=>error);
      if(mode==='abort')f.controller.abort();
      return bytes.length;
    };
    start=createP6StorageMetadataWorkerEntry(f.ports);await denied(start(),true);if(nested)await nested;await denied(start(),true);
    assert.equal(f.writes.length,1,mode);assert.equal(getters,0);
  }
});

test('a pending command stays supervised externally and late cancelled completion cannot start more work',async()=>{
  const f=fixture();let release,settled=false;
  const gate=new Promise(resolve=>{release=resolve;});
  f.ports.sessionCommand=async args=>{f.commands.push(args);return await gate;};
  const start=createP6StorageMetadataWorkerEntry(f.ports),running=start();
  running.then(()=>{settled=true;},()=>{settled=true;});
  for(let i=0;i<10;i++)await Promise.resolve();
  assert.equal(settled,false);assert.equal(f.commands.length,1);assert.equal(f.writes.length,0);
  f.controller.abort();release(account+'\n');await denied(running);await denied(start());
  assert.equal(f.commands.length,1);assert.equal(f.requests.length+f.writes.length,0);
});

test('entry remains an inactive dependency-only module with no native transport or runnable CLI',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-storage-metadata-worker-entry.mjs',import.meta.url),'utf8');
  const imports=[...source.matchAll(/^import .* from '([^']+)';$/gm)].map(match=>match[1]);
  assert.deepEqual(imports,['./package6-storage-metadata-worker-contract.mjs','./package6-storage-metadata-request-port.mjs','./package6-storage-metadata-supervisor.mjs']);
  assert.doesNotMatch(source,/\bprocess\s*\.|\bglobalThis\s*\.|\bconsole\s*\.|\bspawn\s*\(|\bset(?:Timeout|Interval)\s*\(|\bwriteFile\w*\s*\(/);
});
