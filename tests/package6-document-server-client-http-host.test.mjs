import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createDocumentServerClientHttpHost} from '../tools/package6-document-server-client-http-host.mjs';
function fixture(options={}){
  const middleware=[],uses=[],cases=[{id:'read'}];let dispatches=0,destroyed=0,scopes=0;
  const express=()=>({disable:value=>uses.push(['disable',value]),set:(...args)=>uses.push(['set',...args]),use:fn=>middleware.push(fn)});
  express.raw=config=>{uses.push(['raw',config]);return()=>{};};
  class Server extends EventEmitter{
    listen(value){uses.push(['listen',value]);queueMicrotask(()=>this.emit(options.startError?'error':'listening',Error('synthetic')));}
    address(){return {address:'127.0.0.1',port:8099,family:'IPv4'};}
    close(callback){uses.push(['close']);callback();}
    closeIdleConnections(){uses.push(['idle']);}closeAllConnections(){uses.push(['all']);}
  }
  const server=new Server(),bridge={diagnostic:()=>({active:options.pending??false}),dispatch:async(req,res)=>{
    dispatches++;if(options.hold)await options.hold;
    if(options.fail)throw Error('synthetic');assert.deepEqual(req.body,{data:{hello:'synthetic'}});
    assert.ok(Buffer.isBuffer(req.rawBody));return {caseId:'read',route:'getPublicIntakeV2',statusCode:200,responseBytes:3,nativeQualified:false};
  }};
  const host=createDocumentServerClientHttpHost({express,createServer:()=>server,bridge,cases,assertScope:()=>{scopes++;return true;}});
  const req={body:Buffer.from('{"data":{"hello":"synthetic"}}'),destroy:()=>{destroyed++;}},res={destroy:()=>{destroyed++;}};
  return {host,server,middleware,uses,req,res,counts:()=>({dispatches,destroyed,scopes})};
}
test('raw cap precedes parsing, fixed exclusive listener is used, receipt associates once and closure owns only its server',async()=>{
  const x=fixture();assert.equal(x.uses.length,0);await x.host.start();
  assert.deepEqual(x.uses.slice(0,3),[['disable','x-powered-by'],['set','trust proxy',false],['raw',{type:'application/json',limit:16384,inflate:false}]]);
  assert.deepEqual(x.uses[3],['listen',{host:'127.0.0.1',port:8099,exclusive:true}]);
  x.middleware[1](x.req,x.res);const receipt=await x.host.takeServerReceipt('read');assert.equal(receipt.statusCode,200);
  await x.host.stop();assert.equal(x.host.diagnostic().state,'CLOSED');assert.equal(x.host.diagnostic().processShutdownProven,false);
  assert.deepEqual(x.uses.slice(-3),[['close'],['idle'],['all']]);assert.equal(x.counts().dispatches,1);
});
test('bad JSON, oversized input and body-parser errors never enter native wrapper',async()=>{
  for(const mode of ['json','size','parser']){
    const x=fixture();await x.host.start();
    if(mode==='json')x.req.body=Buffer.from('{');if(mode==='size')x.req.body=Buffer.alloc(16385);
    if(mode==='parser')x.middleware[2](Error('synthetic'),x.req,x.res,()=>{});else x.middleware[1](x.req,x.res);
    await new Promise(resolve=>setImmediate(resolve));assert.equal(x.counts().dispatches,0);
    assert.equal(x.host.diagnostic().unsafe,true);await assert.rejects(x.host.stop());
  }
});
test('startup error is one-shot and pending native handler prevents shutdown proof',async()=>{
  const x=fixture({startError:true});await assert.rejects(x.host.start());await assert.rejects(x.host.start());await assert.rejects(x.host.stop());
  const y=fixture({pending:true});await y.host.start();await assert.rejects(y.host.stop());assert.equal(y.host.diagnostic().state,'UNCLOSED');
});
test('server receipt cannot be consumed twice or invented before another case',async()=>{
  const x=fixture();await x.host.start();x.middleware[1](x.req,x.res);await x.host.takeServerReceipt('read');
  await assert.rejects(x.host.takeServerReceipt('read'));await assert.rejects(x.host.stop());
  const y=fixture();await y.host.start();await assert.rejects(y.host.takeServerReceipt('unexpected'));await assert.rejects(y.host.stop());
});
