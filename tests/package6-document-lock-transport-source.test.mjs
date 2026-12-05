import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {buildDocumentLockTransportSource} from '../tools/package6-document-lock-transport-source.mjs';
const built=buildDocumentLockTransportSource();
const {createDocumentLockTransportGuard}=await import('data:text/javascript;base64,'+Buffer.from(built.source).toString('base64'));
function fixture({twice=false,mismatch=false,late=false}={}){
  let calls=0,release;const wait=late?new Promise(resolve=>release=resolve):null,streams=[];
  class Db{
    _settings={grpcOptions:{'grpc.enable_retries':0}};
    createCallOptions(){return {otherArgs:{headers:{'x-synthetic':'fixture'}}};}
    async _retry(name,tag,operation){try{return await operation();}catch(error){if(twice)return operation();throw error;}}
    requestStream(name,bidirectional,request,tag){
      this.createCallOptions(name);
      return this._retry(mismatch?'batchGetDocuments':name,tag,async()=>{
        calls++;if(twice)throw Object.assign(Error('SYNTHETIC'),{code:14});if(wait)await wait;
        const s=new EventEmitter();streams.push(s);return s;
      });
    }
  }
  const db=new Db(),guard=createDocumentLockTransportGuard({db,startedAtMs:1000,now:()=>1000,assertScope:()=>true});guard.install();
  return {db,guard,streams,release,calls:()=>calls,read:tag=>db.requestStream('runQuery',false,{synthetic:true},tag)};
}

test('query source and intake guard pins reject drift and retain source-only admission',()=>{
  assert.throws(()=>buildDocumentLockTransportSource(()=>Buffer.from('changed')));
  assert.throws(()=>buildDocumentLockTransportSource(undefined,()=>Buffer.from('changed')));
  assert.equal(built.manifest.maxQueryStreams,6);assert.equal(built.manifest.executionReady,false);
  assert.match(built.source,/retry=null/);assert.match(built.source,/grpc.enable_retries/);
});

test('six canonical query streams retain no-retry options and closure; a seventh is denied before dispatch',async()=>{
  const x=fixture();
  for(let n=0;n<6;n++){const stream=await x.read('query-'+n);stream.emit('end');}
  assert.equal(x.calls(),6);assert.equal(x.guard.diagnostic().queryCalls,6);assert.equal(x.guard.diagnostic().openStreams,0);
  const options=x.db.createCallOptions('runQuery',[14]);assert.equal(options.retry,null);assert.equal(options.timeout,10000);
  x.guard.close();assert.equal(x.guard.diagnostic().closed,true);
  const y=fixture();for(let n=0;n<6;n++)(await y.read('query-'+n)).emit('end');
  await assert.rejects(y.read('query-7'));assert.equal(y.calls(),6);assert.throws(()=>y.guard.close());
});

test('initial query retry and resumed cursor tag cannot send a second request',async()=>{
  const x=fixture({twice:true});await assert.rejects(x.read('first'));assert.equal(x.calls(),1);assert.equal(x.guard.diagnostic().blockedRetries,1);
  const y=fixture();(await y.read('same-tag')).emit('end');await assert.rejects(y.read('same-tag'));assert.equal(y.calls(),1);
  const z=fixture({mismatch:true});await assert.rejects(z.read('mismatched-method'));assert.equal(z.calls(),0);
});

test('a pending native-shaped query or prematurely closed result never earns clean closure',async()=>{
  const x=fixture({late:true}),pending=x.read('late');await Promise.resolve();assert.throws(()=>x.guard.close());
  x.release();await assert.rejects(pending);assert.equal(x.calls(),1);assert.equal(x.guard.diagnostic().openStreams,1);
  x.streams[0].emit('close');assert.equal(x.guard.diagnostic().openStreams,0);assert.throws(()=>x.guard.close());
  const y=fixture();(await y.read('partial')).emit('close');assert.throws(()=>y.guard.close());
  assert.equal(y.guard.diagnostic().unsafe,true);
});
