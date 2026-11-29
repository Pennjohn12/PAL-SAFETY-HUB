import test from 'node:test';
import assert from 'node:assert/strict';
import {createP6StorageMetadataCommandPort} from '../tools/package6-storage-metadata-command-port.mjs';
import {createP6StorageMetadataWorkerEntry} from '../tools/package6-storage-metadata-worker-entry.mjs';
import {P6_METADATA_SESSION_COMMANDS as C} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {P6_STORAGE_METADATA_SCOPE as S} from '../tools/package6-storage-target-metadata.mjs';
import {validateP6MetadataWorkerResult,P6_METADATA_SUPERVISOR_LIMITS as L} from '../tools/package6-storage-metadata-supervisor.mjs';

// Every external boundary below is synthetic and memory-only. No native
// executor, credential lookup, request, file/environment access or real stdout.
const token='SYNTHETIC_COMMAND_ENTRY_TOKEN_NEVER_OUTPUT';
const good=stdout=>({stdout,stderrBytes:0,exitCode:0,signalCode:null,closed:true});
function response(data){
  let read=false;
  return {status:200,body:{getReader:()=>({
    read:async()=>read?{done:true}:(read=true,{done:false,value:Buffer.from(JSON.stringify(data))}),
    cancel:async()=>{},releaseLock(){}
  })}};
}
function fixture({command,write}={}){
  const controller=new AbortController(),commands=[],requests=[],writes=[];
  const f={controller,commands,requests,writes};
  const sessionCommand=createP6StorageMetadataCommandPort({signal:controller.signal,execute:async spec=>{
    commands.push(spec);
    const output=spec.argv===C.account?'jvpanettiere@gmail.com\n':spec.argv===C.project?S.project+'\n':token+'\n';
    return command?await command(spec,good(output),f):good(output);
  }});
  f.start=createP6StorageMetadataWorkerEntry({signal:controller.signal,sessionCommand,
    fetch:async(url,options)=>{
      requests.push({url,options});
      return response(requests.length===1?{name:'projects/123',projectId:S.project,state:'ACTIVE',unneeded:token}:
        {items:[{name:'synthetic-bucket',projectNumber:'123',location:'US',unneeded:token}],nextPageToken:token});
    },
    write:bytes=>{writes.push(Buffer.from(bytes));return write?write(bytes,f):bytes.byteLength;}
  });
  return f;
}
async function denied(promise,attempted=false){
  await assert.rejects(promise,error=>{
    assert.equal(error.message,'P6_METADATA_ENTRY_DENIED');assert.equal(error.publicationAttempted,attempted);
    assert.equal(String(error).includes(token),false);return true;
  });
}

test('whole actual command-to-publication chain stays inert until start and publishes only validated metadata',async()=>{
  const f=fixture();assert.equal(f.commands.length+f.requests.length+f.writes.length,0);
  const result=await f.start();
  assert.deepEqual(f.commands.map(spec=>spec.argv),[C.account,C.project,C.token]);
  assert.deepEqual(f.requests.map(request=>request.url),S.urls);
  for(const request of f.requests){assert.equal(request.options.headers.Authorization,'Bearer '+token);assert.equal(request.options.signal,f.controller.signal);}
  // Synthetic token output reaches request headers, not process arguments/env,
  // the projection, result or fixed diagnostics. Extra response fields and the
  // synthetic page token are also discarded by the actual collector.
  assert.equal(JSON.stringify(f.commands).includes(token),false);
  assert.equal(f.writes.length,1);const bytes=f.writes[0];
  assert.ok(bytes.length<=L.stdoutBytes);assert.equal(bytes.at(-1),10);assert.equal(bytes.includes(Buffer.from(token)),false);
  const projection=validateP6MetadataWorkerResult(bytes);
  assert.equal(projection.project,S.project);assert.equal(projection.metadataReads,2);assert.equal(projection.incomplete,true);
  assert.equal(projection.executionReady,false);assert.equal(projection.targetSelected,false);assert.equal(projection.writeAuthorized,false);
  assert.deepEqual(result,{status:'OUTPUT_WRITTEN',bytes:bytes.length,executionReady:false});
  await denied(f.start(),true);assert.equal(f.commands.length,3);assert.equal(f.requests.length,2);assert.equal(f.writes.length,1);
});

test('upstream command failure or uncertain closure prevents later credentials, HTTP and publication',async()=>{
  for(const mode of ['account-failed','project-unclosed','token-unclosed','account-throw']){
    let rawReads=0;
    const f=fixture({command:(spec,receipt)=>{
      if(mode==='account-throw'&&spec.argv===C.account)throw {get message(){rawReads++;throw Error(token);}};
      if(mode==='account-failed'&&spec.argv===C.account)return {...receipt,exitCode:1};
      if((mode==='project-unclosed'&&spec.argv===C.project)||(mode==='token-unclosed'&&spec.argv===C.token))return {...receipt,closed:false};
      return receipt;
    }});
    await denied(f.start());const count=f.commands.length;await denied(f.start());
    assert.equal(count,mode.startsWith('account-')?1:mode==='project-unclosed'?2:3,mode);
    assert.equal(f.commands.length,count);assert.equal(f.requests.length,0,mode);assert.equal(f.writes.length,0,mode);assert.equal(rawReads,0);
    if(mode!=='token-unclosed')assert.ok(!f.commands.some(spec=>spec.argv===C.token));
  }
});

test('command-time and post-token queued cancellation cannot enter HTTP or publish late success',async()=>{
  for(const phase of ['during-project','after-token-receipt']){
    let inspectedClosure=false,queuedAbort=false;
    const f=fixture({command:(spec,receipt,context)=>{
      if(phase==='during-project'&&spec.argv===C.project){context.controller.abort();return receipt;}
      if(phase==='after-token-receipt'&&spec.argv===C.token)return new Proxy(receipt,{
        getOwnPropertyDescriptor(target,key){
          if(key==='closed'){
            inspectedClosure=true;
            queueMicrotask(()=>{queuedAbort=true;context.controller.abort();});
          }
          return Reflect.getOwnPropertyDescriptor(target,key);
        }
      });
      return receipt;
    }});
    await denied(f.start());await denied(f.start());
    assert.equal(f.commands.length,phase==='during-project'?2:3,phase);
    assert.equal(f.requests.length,0,phase);assert.equal(f.writes.length,0,phase);
    if(phase==='after-token-receipt'){assert.equal(inspectedClosure,true);assert.equal(queuedAbort,true);}
  }
});

test('successful command and metadata stages cannot hide a failed final write or trigger a resend',async()=>{
  for(const mode of ['short','throw']){
    let rawReads=0;
    const f=fixture({write:bytes=>{
      if(mode==='short')return bytes.length-1;
      throw {get message(){rawReads++;throw Error(token);}};
    }});
    await denied(f.start(),true);await denied(f.start(),true);
    assert.equal(f.commands.length,3);assert.equal(f.requests.length,2);assert.equal(f.writes.length,1);assert.equal(rawReads,0);
    assert.equal(f.writes[0].includes(Buffer.from(token)),false);
    // Attempted output may exist. Rejection is not rollback or delivery proof.
  }
});
