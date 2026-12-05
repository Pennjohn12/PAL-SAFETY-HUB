// Retained method text + injected clients/streams only, never the SDK graph.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {EventEmitter} from 'node:events';
import {reviewIntakeTransportSources,createDocumentIntakeTransportGuard} from '../tools/package6-document-intake-runtime-transport.mjs';
const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
const firestore=base+'@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const grpc=base+'@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/build/src/';
const sources={index:fs.readFileSync(firestore+'index.js'),reader:fs.readFileSync(firestore+'document-reader.js'),
  gax:fs.readFileSync(base+'google-gax@6.12.1/node_modules/google-gax/build/src/gax.js'),
  grpcRetry:fs.readFileSync(grpc+'retrying-call.js'),grpcOptions:fs.readFileSync(grpc+'channel-options.js')};
const reviewed=reviewIntakeTransportSources(sources);
const options=new Function('CLOUD_RESOURCE_HEADER','return ({'+reviewed.callOptionsSource+'}).createCallOptions;')('google-cloud-resource-prefix');
const retry=new Function('backoff_1','exports','logger_1','util_1','return ({'+reviewed.retrySource+'})._retry;')(
  {ExponentialBackoff:class{async backoffAndWait(){}}},{MAX_REQUEST_RETRIES:5},{logger(){}},{isPermanentRpcError:error=>error.code===9});
function fixture({rpcError,lateRpc}={}){
  let time=1000000,rpcs=0,scope=true;const calls=[],streams=[];
  class Db{
    _settings={grpcOptions:{'grpc.enable_retries':0},customHeaders:{'x-synthetic':'fixture'}};
    formattedName='projects/pal-safety-hub-staging/databases/(default)';
    async requestStream(name,bidirectional,request,tag){
      calls.push(this.createCallOptions(name));
      return this._retry(name,tag,async()=>{rpcs++;if(lateRpc)await lateRpc;if(rpcError)throw rpcError;const stream=new EventEmitter();streams.push(stream);return stream;});
    }
  }
  Object.defineProperty(Db.prototype,'createCallOptions',{value:options,configurable:true});
  Object.defineProperty(Db.prototype,'_retry',{value:retry,configurable:true});
  const db=new Db(),guard=createDocumentIntakeTransportGuard({db,startedAtMs:1000000,assertScope:()=>scope,now:()=>time});guard.install();
  return{db,guard,streams,calls,rpcs:()=>rpcs,setTime:value=>time=value,revoke:()=>scope=false,
    read:tag=>db.requestStream('batchGetDocuments',false,{synthetic:true},tag)};
}

test('retained GAX null override and grpc NO_RETRY source branches support the exact preparation',()=>{
  assert.equal(reviewed.nativeQualified,false);
  for(const key of Object.keys(sources))assert.throws(()=>reviewIntakeTransportSources({...sources,[key]:Buffer.from('drift')}));
  const gax=sources.gax.toString('utf8'),start=gax.indexOf('function mergeRetryOptions('),end=gax.indexOf('\n/**',start);
  const merge=new Function(gax.slice(start,end)+';return mergeRetryOptions;')();
  assert.equal(merge({retryCodes:[4,14]},null),null);
  const grpcText=sources.grpcRetry.toString('utf8');
  assert.match(grpcText,/if \(channel\.getOptions\(\)\['grpc.enable_retries'\] === 0\) \{\s*this.state = 'NO_RETRY';\s*this.maxAttempts = 1;/);
  assert.match(grpcText,/if \(this.state === 'NO_RETRY'\) \{\s*this.commitCall\(callIndex\);\s*this.reportStatus\(status\);\s*return;/);
});

test('native option header construction is retained while every finite call disables GAX retries',async()=>{
  const x=fixture();
  for(let i=0;i<18;i++){const stream=await x.read('tag-'+i);stream.emit('end');}
  for(const name of ['commit','commit','rollback','rollback'])x.calls.push(x.db.createCallOptions(name,[10,14]));
  assert.equal(x.rpcs(),18);assert.equal(x.guard.diagnostic().openStreams,0);
  for(const call of x.calls){assert.equal(call.retry,null);assert.equal(call.timeout,10000);
    assert.deepEqual(call.otherArgs.headers,{'google-cloud-resource-prefix':x.db.formattedName,'x-synthetic':'fixture'});}
  assert.equal(x.guard.diagnostic().optionCalls,22);x.guard.close();await assert.rejects(x.read('after-close'));
});

test('real retained retry loop cannot dispatch twice and preserves the original failed operation',async()=>{
  const original=Object.assign(Error('synthetic-primary'),{code:14}),x=fixture({rpcError:original});
  await assert.rejects(x.read('one'),error=>error===original);
  assert.equal(x.rpcs(),1);assert.equal(x.guard.diagnostic().blockedRetries,1);assert.equal(x.guard.diagnostic().pending,0);
  assert.throws(()=>x.guard.close());
});

test('document-reader restart, channel setting drift and extra operation caps are terminal',async()=>{
  const x=fixture(),stream=await x.read('same');stream.emit('end');
  await assert.rejects(x.read('same'));assert.equal(x.rpcs(),1);assert.throws(()=>x.guard.close());
  const y=fixture();y.db._settings.grpcOptions['grpc.enable_retries']=1;await assert.rejects(y.read('one'));assert.equal(y.rpcs(),0);
  const changed=fixture();Object.defineProperty(Object.getPrototypeOf(changed.db),'_retry',{value:async()=>null});
  assert.throws(()=>changed.guard.close());assert.equal(changed.guard.diagnostic().unsafe,true);
  const z=fixture();for(let i=0;i<18;i++){const s=await z.read('tag-'+i);s.emit('end');}
  await assert.rejects(z.read('nineteen'));assert.equal(z.rpcs(),18);
});

test('pending stream/start and expired scope cannot yield transport closure',async()=>{
  let release;const wait=new Promise(resolve=>release=resolve),x=fixture({lateRpc:wait}),pending=x.read('one');
  await Promise.resolve();assert.throws(()=>x.guard.close());release();await assert.rejects(pending);assert.equal(x.rpcs(),1);
  assert.equal(x.guard.diagnostic().openStreams,1);assert.throws(()=>x.guard.close());
  x.streams[0].emit('close');assert.equal(x.guard.diagnostic().openStreams,0);assert.throws(()=>x.guard.close());
  const y=fixture(),stream=await y.read('one');assert.equal(y.guard.diagnostic().openStreams,1);assert.throws(()=>y.guard.close());
  stream.emit('close');assert.throws(()=>y.guard.close());assert.equal(y.guard.diagnostic().openStreams,0);
  const z=fixture();z.setTime(1240000);await assert.rejects(z.read('one'));assert.equal(z.rpcs(),0);
});
