import test from 'node:test';
import assert from 'node:assert/strict';
import {createP6StorageMetadataRequestPort} from '../tools/package6-storage-metadata-request-port.mjs';
import {runP6StorageMetadataWorker,P6_METADATA_SESSION_COMMANDS as C} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {P6_STORAGE_METADATA_SCOPE as S} from '../tools/package6-storage-target-metadata.mjs';
const secret='SYNTHETIC_TOKEN_NOT_EVIDENCE';
const options=signal=>({method:'GET',redirect:'error',signal,headers:{Authorization:'Bearer '+secret,Accept:'application/json'}});
function response(data){let used=false;return {status:200,body:{getReader:()=>({read:async()=>used?{done:true}:(used=true,{done:false,value:Buffer.from(JSON.stringify(data))}),cancel:async()=>{},releaseLock(){}})}};}
test('actual worker and collector use only the guarded two-GET port, with no construction dispatch or token output',async()=>{
  const abort=new AbortController(),calls=[],commands=[];
  const request=createP6StorageMetadataRequestPort({signal:abort.signal,fetch:async(url,value)=>{calls.push({url,value});return response(calls.length===1?{name:'projects/123',projectId:S.project,state:'ACTIVE'}:{items:[]});}});
  assert.equal(calls.length,0);
  const result=await runP6StorageMetadataWorker({signal:abort.signal,request,sessionCommand:async args=>{commands.push(args);return args===C.account?'jvpanettiere@gmail.com\n':args===C.project?S.project+'\n':secret+'\n';}});
  assert.deepEqual(commands,Object.values(C));assert.deepEqual(calls.map(c=>c.url),S.urls);assert.equal(result.metadataReads,2);
  assert.equal(JSON.stringify(result).includes(secret),false);assert.ok(calls.every(c=>Object.isFrozen(c.value)&&Object.isFrozen(c.value.headers)));
  await assert.rejects(request(S.urls[1],options(abort.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);assert.equal(calls.length,2);
});
test('wrong URL/order, redirect, signal, headers, body or accessors deny before provider and make denial sticky',async()=>{
  for(const change of [p=>p.url='https://example.invalid',p=>p.url=S.urls[1],p=>p.value.redirect='follow',p=>p.value.method='POST',
    p=>p.value.signal=new AbortController().signal,p=>p.value.body='PRIVATE',p=>p.value.headers.extra='PRIVATE',
    p=>Object.defineProperty(p.value,'method',{get(){throw Error('PRIVATE');}})]){
    const abort=new AbortController();let count=0;const request=createP6StorageMetadataRequestPort({signal:abort.signal,fetch:async()=>{count++;}});
    const p={url:S.urls[0],value:options(abort.signal)};change(p);
    await assert.rejects(request(p.url,p.value),/^Error: P6_METADATA_TRANSPORT_DENIED$/);
    await assert.rejects(request(S.urls[0],options(abort.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);assert.equal(count,0);
  }
});
test('abort after await, provider failure, changed token and callback reentry cannot publish or dispatch extra requests',async()=>{
  for(const kind of ['abort','throw','token','reentry']){
    const abort=new AbortController();let calls=0,request,nested;
    request=createP6StorageMetadataRequestPort({signal:abort.signal,fetch:async()=>{calls++;
      if(kind==='abort')abort.abort();if(kind==='throw')throw Error('PRIVATE provider failure');
      if(kind==='reentry')nested=request(S.urls[1],options(abort.signal)).catch(e=>e.message);
      return {status:200};}});
    if(kind==='token'){
      await request(S.urls[0],options(abort.signal));const changed=options(abort.signal);changed.headers.Authorization='Bearer DIFFERENT';
      await assert.rejects(request(S.urls[1],changed),/^Error: P6_METADATA_TRANSPORT_DENIED$/);
    }else await assert.rejects(request(S.urls[0],options(abort.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);
    if(nested)assert.equal(await nested,'P6_METADATA_TRANSPORT_DENIED');
    assert.equal(calls,1);await assert.rejects(request(S.urls[1],options(abort.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);assert.equal(calls,1);
  }
});
test('construction rejects extra/accessor/non-native signal inputs and pre-abort never reaches provider',async()=>{
  const a=new AbortController();let called=false;
  const extra={fetch:async()=>{},signal:a.signal,extra:true};assert.throws(()=>createP6StorageMetadataRequestPort(extra),/^Error: P6_METADATA_TRANSPORT_INPUT$/);
  const accessor={signal:a.signal};Object.defineProperty(accessor,'fetch',{enumerable:true,get(){called=true;throw 0;}});
  assert.throws(()=>createP6StorageMetadataRequestPort(accessor),/^Error: P6_METADATA_TRANSPORT_INPUT$/);assert.equal(called,false);
  assert.throws(()=>createP6StorageMetadataRequestPort({fetch:async()=>{},signal:{aborted:false}}),/^Error: P6_METADATA_TRANSPORT_INPUT$/);
  a.abort();const request=createP6StorageMetadataRequestPort({fetch:async()=>{called=true;},signal:a.signal});
  await assert.rejects(request(S.urls[0],options(a.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);assert.equal(called,false);
});
test('Proxy inspection cannot dispatch nested requests or dispatch after sticky denial or abort',async()=>{
  for(const kind of ['invalid-nested','valid-nested','abort']){
    const abort=new AbortController();let calls=0,triggered=false,nested,request;
    request=createP6StorageMetadataRequestPort({signal:abort.signal,fetch:async()=>{calls++;return {status:200};}});
    const value=options(abort.signal);
    value.headers=new Proxy(value.headers,{getOwnPropertyDescriptor(target,key){
      if(!triggered){triggered=true;if(kind==='abort')abort.abort();
        else nested=request(kind==='invalid-nested'?'https://example.invalid':S.urls[0],options(abort.signal)).catch(e=>e.message);}
      return Reflect.getOwnPropertyDescriptor(target,key);
    }});
    await assert.rejects(request(S.urls[0],value),/^Error: P6_METADATA_TRANSPORT_DENIED$/);
    if(nested)await nested;assert.equal(calls,0,kind);
    await assert.rejects(request(S.urls[0],options(abort.signal)),/^Error: P6_METADATA_TRANSPORT_DENIED$/);assert.equal(calls,0);
  }
});
