// Actual pinned application bundle, injected HTTP/onCall/database only.
// No SDK, server/listener, socket, emulator or native acceptance execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentServerClientCallableBridge} from '../tools/package6-document-server-client-callable-bridge.mjs';
function fixture(cases,hold){
  const f=createDocumentServerFixture(),registered=[];f.enable();
  const nativePort=(config,handler)=>{registered.push(config);return async(req,res)=>{
    if(hold)await hold;
    try{const value=await handler({data:req.body.data});res.statusCode=200;res.end(JSON.stringify({injectedResult:value}));}
    catch(error){res.statusCode=400;res.end(JSON.stringify({injectedError:error.code??'internal'}));}
  };};
  const plan=cases??[{id:'read',route:'getPublicIntakeV2',data:f.request.data},
    {id:'write',route:'updatePublicIntakeV2',data:{...f.request.data,action:'basic',payload:{name:'Synthetic Changed'}}}];
  const bridge=createDocumentServerClientCallableBridge({bundle:buildDocumentInitiationSource(),hostPorts:{...f.options,onCall:nativePort},cases:plan});
  function request(index){const row=plan[index],body={data:row.data},rawBody=Buffer.from(JSON.stringify(body));
    return {method:'POST',url:bridge.paths[row.route],socket:{remoteAddress:'127.0.0.1',localAddress:'127.0.0.1',localPort:8099},
      body,rawBody,headers:{host:'127.0.0.1:8099','content-type':'application/json','content-length':String(rawBody.length)}};}
  class Response extends EventEmitter{constructor(){super();this.parts=[];this.statusCode=200;}
    write(data){this.parts.push(data);return true;}
    end(data){if(data)this.parts.push(data);this.emit('finish');return this;}
    destroy(){this.emit('close');}}
  return {f,bridge,request,Response,registered};
}
test('binds two actual application handlers to supplied wrapper without claiming native proof',async()=>{
  const x=fixture();assert.equal(x.registered.length,2);
  for(let i=0;i<2;i++){const response=new x.Response(),original=response.end;
    const receipt=await x.bridge.dispatch(x.request(i),response);assert.equal(receipt.nativeQualified,false);
    assert.equal(receipt.statusCode,200);assert.equal(response.end,original);}
  assert.equal(x.f.rows.get('newHireIntakes/intake-1').name,'Synthetic Changed');
  assert.equal(x.f.mutations.length,1);x.bridge.close();
  assert.deepEqual([x.bridge.diagnostic().completed,x.bridge.diagnostic().providerAttempts,x.bridge.diagnostic().executionReady],[2,0,false]);
});
test('aborted transport cannot claim closure while its wrapper remains pending',async()=>{
  let release;const hold=new Promise(resolve=>{release=resolve;}),x=fixture(undefined,hold),res=new x.Response();
  const work=x.bridge.dispatch(x.request(0),res);
  await Promise.resolve();res.destroy();await assert.rejects(work);
  assert.equal(x.bridge.diagnostic().active,true);assert.throws(()=>x.bridge.close());
  release();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(x.bridge.diagnostic().active,false);assert.equal(x.f.mutations.length,0);
  assert.equal(x.bridge.diagnostic().completed,0);assert.throws(()=>x.bridge.close());
});
test('rejects endpoint, peer, authentication, body and response limit violations',async()=>{
  for(const mutate of [req=>req.url='/other',req=>req.socket.remoteAddress='::1',req=>req.headers.authorization='Bearer forbidden',
    req=>req.headers.origin='http://example.invalid',req=>req.headers['x-callable-context-auth']='forbidden',req=>req.body.data={intakeId:'other'},req=>req.headers['content-length']='0']){
    const x=fixture(),req=x.request(0);mutate(req);await assert.rejects(x.bridge.dispatch(req,new x.Response()));
    assert.equal(x.f.mutations.length,0);assert.throws(()=>x.bridge.close());
  }
  const x=fixture();x.f.rows.get('newHireIntakes/intake-1').name='x'.repeat(70000);
  await assert.rejects(x.bridge.dispatch(x.request(0),new x.Response()));assert.equal(x.bridge.diagnostic().unsafe,true);
});
test('scope excludes private writer actions, source changes and extra case reuse',async()=>{
  const x=fixture([{id:'read',route:'getPublicIntakeV2',data:{intakeId:'intake-1',token:'synthetic-capability'}}]);
  await x.bridge.dispatch(x.request(0),new x.Response());await assert.rejects(x.bridge.dispatch(x.request(0),new x.Response()));
  assert.throws(()=>fixture([{id:'w4',route:'updatePublicIntakeV2',data:{action:'w4'}}]));
  const f=createDocumentServerFixture(),bundle=buildDocumentInitiationSource();
  assert.throws(()=>createDocumentServerClientCallableBridge({bundle:{...bundle,manifest:{...bundle.manifest,state:'CHANGED'}},hostPorts:f.options,
    cases:[{id:'read',route:'getPublicIntakeV2',data:f.request.data}]}));
});
