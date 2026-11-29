import test from 'node:test';
import assert from 'node:assert/strict';
import {runP6StorageMetadataWorker,P6_METADATA_SESSION_COMMANDS as commands} from '../tools/package6-storage-metadata-worker-contract.mjs';
const account='jvpanettiere@gmail.com',project='pal-safety-hub-staging',secret='SYNTHETIC_TOKEN_ONLY';
function reply(data){let done=false;return {status:200,body:{getReader:()=>({read:async()=>done?{done:true}:(done=true,{done:false,value:Buffer.from(JSON.stringify(data))}),cancel:async()=>{},releaseLock(){}})}};}
function fixture(){
  const controller=new AbortController(),calls=[],requests=[];
  const ports={signal:controller.signal,sessionCommand:async args=>{calls.push(args);return [account+'\r\n',project+'\n',secret+'\n'][calls.length-1];},
    request:async(url,options)=>{requests.push({url,options});return reply(requests.length===1?{name:'projects/123',projectId:project,state:'ACTIVE'}:{items:[{name:'synthetic-test-bucket',projectNumber:'123',location:'US'}]});}};
  return {controller,calls,requests,ports};
}
async function safeFailure(promise,pattern){
  await assert.rejects(promise,error=>{
    assert.match(error.message,/^P6_METADATA_WORKER_(INPUT|ACCOUNT|PROJECT|TOKEN|COLLECT)_[A-Z_]+$/);
    assert.ok(!error.message.includes(secret));assert.ok(!error.message.includes('PRIVATE'));
    if(pattern)assert.match(error.message,pattern);return true;
  });
}
test('actual collector success uses exact three frozen commands then exactly two GETs with safe projection',async()=>{
  const f=fixture(),result=await runP6StorageMetadataWorker(f.ports);
  assert.deepEqual(f.calls,[commands.account,commands.project,commands.token]);assert.equal(f.requests.length,2);
  assert.deepEqual(commands.account,['auth','list','--filter=status:ACTIVE','--format=value(account)']);
  assert.deepEqual(commands.project,['config','get-value','project']);
  assert.deepEqual(commands.token,['auth','print-access-token','--account='+account,'--configuration=NONE']);
  assert.ok(Object.isFrozen(commands));for(const command of f.calls)assert.ok(Object.isFrozen(command));
  for(const {url,options} of f.requests){assert.equal(options.method,'GET');assert.equal(options.redirect,'error');assert.equal(options.headers.Authorization,'Bearer '+secret);assert.equal(url.includes(secret),false);}
  assert.equal(result.metadataReads,2);assert.equal(result.project,project);assert.equal(result.executionReady,false);assert.equal(result.writeAuthorized,false);
  assert.equal(JSON.stringify(result).includes(secret),false);assert.ok(Object.isFrozen(result));
});
test('wrong account or project blocks token and API; whitespace and multiple accounts are not normalized',async()=>{
  for(const [stage,value] of [[1,'someone@example.test\n'],[1,' '+account+'\n'],[1,account+'\nother@example.test\n'],[2,'production\n'],[2,project+' \n']]){
    const f=fixture(),base=f.ports.sessionCommand;f.ports.sessionCommand=async args=>{const normal=await base(args);return f.calls.length===stage?value:normal;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),stage===1?/ACCOUNT/:/PROJECT/);assert.equal(f.calls.length,stage);assert.equal(f.requests.length,0);
  }
});
test('every command rejects raw errors including throwing error accessors without retry or raw leakage',async()=>{
  for(const stage of [1,2,3]){const f=fixture();let getters=0;
    f.ports.sessionCommand=async args=>{f.calls.push(args);if(f.calls.length===stage)throw {get message(){getters++;throw Error(secret);},get safeCode(){getters++;throw Error('PRIVATE');}};return f.calls.length===1?account:project;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),/UNAVAILABLE$/);assert.equal(getters,0);assert.equal(f.calls.length,stage);assert.equal(f.requests.length,0);
  }
});
test('abort before or after each command prevents the next dispatch',async()=>{
  const early=fixture();early.controller.abort();await safeFailure(runP6StorageMetadataWorker(early.ports),/ABORTED$/);assert.equal(early.calls.length,0);
  for(const stage of [1,2,3]){const f=fixture(),base=f.ports.sessionCommand;
    f.ports.sessionCommand=async args=>{const value=await base(args);if(f.calls.length===stage)f.controller.abort();return value;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),/ABORTED$/);assert.equal(f.calls.length,stage);assert.equal(f.requests.length,0);
  }
});
test('command framing and 4096-byte caps reject malformed outputs at every stage',async()=>{
  for(const stage of [1,2,3])for(const output of ['',null,{},secret+'\n\n',secret+'\r',secret+'\0','x'.repeat(4097),'é'.repeat(2049)]){
    const f=fixture(),base=f.ports.sessionCommand;f.ports.sessionCommand=async args=>{const normal=await base(args);return f.calls.length===stage?output:normal;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),/COMMAND_OUTPUT$/);assert.equal(f.calls.length,stage);assert.equal(f.requests.length,0);
  }
  const f=fixture(),base=f.ports.sessionCommand;f.ports.sessionCommand=async args=>{const normal=await base(args);return f.calls.length===3?'x'.repeat(4096):normal;};
  const result=await runP6StorageMetadataWorker(f.ports);assert.equal(result.metadataReads,2);
});
test('malformed options accessors signals and proxy failures stay sanitized without invoking getters',async()=>{
  const f=fixture();let getters=0;const get=()=>{getters++;throw Error(secret);};
  for(const options of [undefined,null,[],{...f.ports,extra:true},{get sessionCommand(){return get();},request:f.ports.request,signal:f.ports.signal},
    new Proxy({},{getPrototypeOf(){throw Error('PRIVATE');}}),{...f.ports,signal:{get aborted(){return get();}}},{...f.ports,signal:{aborted:'false'}}]){
    await safeFailure(runP6StorageMetadataWorker(options));
  }
  assert.equal(getters,0);assert.equal(f.calls.length,0);assert.equal(f.requests.length,0);
  const ownOverride=new AbortController().signal;Object.defineProperty(ownOverride,'aborted',{get});await safeFailure(runP6StorageMetadataWorker({...f.ports,signal:ownOverride}));assert.equal(getters,0);
});
test('actual collector abort request rejection and malformed reply stay fixed-error and never resend',async()=>{
  for(const stage of [1,2])for(const mode of ['abort','reject','malformed']){
    const f=fixture(),base=f.ports.request;f.ports.request=async(...args)=>{const response=await base(...args);if(f.requests.length===stage){if(mode==='abort')f.controller.abort();if(mode==='reject')throw Error('PRIVATE '+secret);if(mode==='malformed')return reply({items:'PRIVATE '+secret});}return response;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),/COLLECT_/);assert.equal(f.calls.length,3);assert.equal(f.requests.length,stage);
  }
});
test('abort during body read or final body cancellation prevents publication',async()=>{
  for(const stage of [1,2])for(const at of ['read','cancel']){const f=fixture(),base=f.ports.request;
    f.ports.request=async(...args)=>{const response=await base(...args);if(f.requests.length===stage){const get=response.body.getReader;response.body.getReader=()=>{const r=get(),original=r[at];r[at]=async()=>{const value=await original();f.controller.abort();return value;};return r;};}return response;};
    await safeFailure(runP6StorageMetadataWorker(f.ports),/COLLECT_/);assert.equal(f.requests.length,stage);assert.equal(f.calls.length,3);
  }
});
test('hung commands and requests stay pending without retry; parent supervisor owns their deadline',async()=>{
  for(const kind of ['command','request']){const f=fixture();let release,settled=false;const gate=new Promise(resolve=>{release=resolve;});
    if(kind==='command')f.ports.sessionCommand=async args=>{f.calls.push(args);await gate;return account;};
    else f.ports.request=async(...args)=>{f.requests.push(args);await gate;return reply({name:'projects/123',projectId:project,state:'ACTIVE'});};
    const running=runP6StorageMetadataWorker(f.ports);running.then(()=>{settled=true;},()=>{settled=true;});
    for(let i=0;i<12;i++)await Promise.resolve();assert.equal(settled,false);assert.equal(f.calls.length,kind==='command'?1:3);assert.equal(f.requests.length,kind==='command'?0:1);
    f.controller.abort();release();await safeFailure(running);assert.equal(f.calls.length,kind==='command'?1:3);assert.equal(f.requests.length,kind==='command'?0:1);
  }
});

test('collector strips unknown secret fields and opaque pagination rather than returning raw provider payload',async()=>{
  const f=fixture();f.ports.signal={aborted:false};
  f.ports.request=async(url,options)=>{f.requests.push({url,options});return reply(f.requests.length===1?
    {name:'projects/123',projectId:project,state:'ACTIVE',extraSecret:secret}:
    {items:[],nextPageToken:secret,extraSecret:secret});};
  const result=await runP6StorageMetadataWorker(f.ports);assert.equal(result.incomplete,true);
  assert.equal(JSON.stringify(result).includes(secret),false);assert.equal(f.requests.length,2);assert.equal(f.calls.length,3);
});
