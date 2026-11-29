// Injected SDK ports only. No SDK, HTTP, listener, emulator or browser executes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {runDocumentServerClientCallableClient as run} from '../tools/package6-document-server-client-callable-client.mjs';
import {DOCUMENT_CALLABLE_BRIDGE_SCOPE as C} from '../tools/package6-document-server-client-callable-bridge.mjs';
function model({failure,receiptFailure=false,disposeFailure=false}={}){
  const calls=[],apps=[],outcomes=[];
  const cases=[{id:'read',route:'getPublicIntakeV2',data:{intakeId:'synthetic',token:'synthetic'}},
    {id:'expired',route:'getPublicIntakeV2',data:{intakeId:'expired',token:'synthetic'}}];
  const expired=Object.assign(Error('This PAL link expired. Ask PAL Office for a new link.'),{code:'functions/deadline-exceeded'});
  const sdk={getApps:()=>apps,initializeApp(options,name){const app={options,name};apps.push(app);calls.push('init');return app;},
    async deleteApp(app){calls.push('delete');if(disposeFailure)throw Error('dispose');apps.splice(apps.indexOf(app),1);},
    getFunctions:app=>({app}),connectFunctionsEmulator(f,host,port){assert.equal(host,'127.0.0.1');assert.equal(port,8099);calls.push('connect');},
    httpsCallable(f,route,options){assert.deepEqual(options,{timeout:45000});return async data=>{
      calls.push('call');if(failure)throw failure;if(data.intakeId==='expired')throw expired;return {data:{synthetic:true}};};}};
  const contract={cases,manifest:{project:C.project,bundleSha256:C.bundleSha256,caseCount:2,startedAtMs:100,notAfterMs:1000},
    assertOutcome(id,result){outcomes.push(id);assert.deepEqual(result,id==='read'?{data:{synthetic:true}}:{code:'functions/deadline-exceeded'});}};
  const input={sdk,contract,now:()=>200,assertScope:()=>true,takeServerReceipt:async id=>({caseId:id,route:'getPublicIntakeV2',
    responseBytes:50,statusCode:receiptFailure?200:id==='read'?200:504})};
  return {input,calls,apps,outcomes};
}
test('uses app/functions APIs once per case and deletes its owned app without native credit',async()=>{
  const x=model(),result=await run(x.input);assert.equal(result.matched,2);assert.equal(result.appDisposed,true);
  assert.equal(result.nativeQualified,false);assert.equal(result.transportShutdownProven,false);
  assert.deepEqual(x.calls,['init','connect','call','call','delete']);assert.equal(x.apps.length,0);
});
test('SDK timeout cannot masquerade as expected application deadline denial',async()=>{
  const failure=Object.assign(Error('deadline-exceeded'),{code:'functions/deadline-exceeded'}),x=model({failure});
  await assert.rejects(run(x.input),error=>error===failure);assert.deepEqual(x.outcomes,[]);assert.equal(x.calls.filter(v=>v==='call').length,1);assert.equal(x.apps.length,0);
});
test('expected denial needs matching server completion and preserves native error on mismatch',async()=>{
  const x=model({receiptFailure:true});await assert.rejects(run(x.input),error=>error instanceof AggregateError&&error.cause.code==='functions/deadline-exceeded');
  assert.deepEqual(x.outcomes,['read']);assert.equal(x.apps.length,0);
});
test('unexpected SDK error and disposal failure are both retained, never retried',async()=>{
  const failure=Object.assign(Error('transport'),{code:'functions/unavailable'}),x=model({failure,disposeFailure:true});
  await assert.rejects(run(x.input),error=>error instanceof AggregateError&&error.cause===failure&&error.errors[1].message==='dispose');
  assert.equal(x.calls.filter(v=>v==='call').length,1);assert.equal(x.calls.filter(v=>v==='delete').length,1);
});
test('scope failure and preexisting app cannot cause import, call or deletion of foreign app',async()=>{
  const x=model();x.input.assertScope=()=>false;await assert.rejects(run(x.input));assert.deepEqual(x.calls,[]);
  const y=model();y.apps.push({name:'p6-document-server-client-r01'});await assert.rejects(run(y.input));assert.deepEqual(y.calls,[]);assert.equal(y.apps.length,1);
});
