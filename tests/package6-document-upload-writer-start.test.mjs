import test from 'node:test';
import assert from 'node:assert/strict';
import {Writable} from 'node:stream';
import {createDocumentUploadWriterStart as prepare} from '../tools/package6-document-upload-writer-start-source.mjs';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
// Small public-Writable contract fixture, NOT another application/backend model.
// The source-derived constructor/_write/_final composition is covered by the
// existing full document journey, which imports this actual writer assembly.
function fixture(options={}){
  const start=deferred(),failures=[],chunks=[];let scope,nativeWrites=0,nativeFinals=0,constructorStarts=0;
  const upload=new Writable({highWaterMark:1,autoDestroy:true,emitClose:true,
    write(chunk,encoding,callback){nativeWrites++;this.emit('writing');chunks.push(Buffer.from(chunk));
      if(!options.holdWrite)queueMicrotask(()=>callback(options.writeError));},
    final(callback){nativeFinals++;if(!options.holdStart)start.resolve();callback();}
  });
  upload.once('writing',()=>{constructorStarts++;scope.observeStart(start.promise);});
  scope=prepare({upload,onFailure:error=>failures.push(error),enter:fn=>fn()});
  return {upload,scope,start,failures,chunks,counts:()=>({nativeWrites,nativeFinals,constructorStarts})};
}
function noCredit(scope){for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','uploadClosureProven'])assert.equal(scope.diagnostic()[key],false);}

test('public write/end preserves constructor start, backpressure return, callbacks, finish and close',async()=>{
  const x=fixture();await x.scope.run(Buffer.from('%PDF-test'));
  assert.deepEqual(x.counts(),{nativeWrites:1,nativeFinals:1,constructorStarts:1});assert.deepEqual(x.chunks,[Buffer.from('%PDF-test')]);
  const d=x.scope.diagnostic();assert.equal(d.writeReturn,false);assert.equal(d.starts,1);assert.equal(d.writeCallbacks,1);
  assert.equal(d.endCallbacks,1);assert.equal(d.startSettled,true);assert.equal(d.finished,true);assert.equal(d.closed,true);noCredit(x.scope);
  x.scope.close();assert.equal(x.upload.write,Writable.prototype.write);assert.equal(x.upload.end,Writable.prototype.end);
});

test('partial, altered or non-buffer producer is denied before any write or constructor start',async()=>{
  for(const input of [Buffer.from('%PDF'),Buffer.from('%PDF-evil'),'%PDF-test']){
    const x=fixture();await assert.rejects(x.scope.run(input),/P6_UPLOAD_WRITER_START_DENIED/);await tick();
    assert.deepEqual(x.counts(),{nativeWrites:0,nativeFinals:0,constructorStarts:0});assert.equal(x.upload.listenerCount('writing'),1);
    x.scope.close();noCredit(x.scope);
  }
});

test('caller buffer mutation cannot change the admitted native write bytes',async()=>{
  const x=fixture(),input=Buffer.from('%PDF-test'),run=x.scope.run(input);input.fill(0);await run;
  assert.deepEqual(x.chunks,[Buffer.from('%PDF-test')]);x.scope.close();
});

test('original write error survives and original start settlement is still required before restoring hooks',async()=>{
  const primary=Error('native write failure');const x=fixture({writeError:primary,holdStart:true});
  await assert.rejects(x.scope.run(Buffer.from('%PDF-test')),error=>error===primary);await tick();
  assert.deepEqual(x.failures,[primary]);assert.equal(x.upload.errored,primary);assert.equal(x.scope.diagnostic().closed,true);
  assert.equal(x.scope.diagnostic().startSettled,false);assert.throws(()=>x.scope.close());
  x.start.reject(primary);await tick();x.scope.close();
});

test('extra producer and reentrant run cannot start a second upload or release the old result again',async()=>{
  const x=fixture({holdWrite:true});const first=x.scope.run(Buffer.from('%PDF-test'));
  assert.throws(()=>x.upload.write(Buffer.from('x')),/P6_UPLOAD_WRITER_START_DENIED/);
  await assert.rejects(first);await assert.rejects(x.scope.run(Buffer.from('%PDF-test')));
  x.start.reject(Error('cancelled original start'));await tick();assert.equal(x.counts().constructorStarts,1);assert.equal(x.counts().nativeWrites,1);x.scope.close();
  const y=fixture();await y.scope.run(Buffer.from('%PDF-test'));await assert.rejects(y.scope.run(Buffer.from('%PDF-test')));
  assert.equal(y.counts().constructorStarts,1);y.scope.close();
});

test('unexpected end and borrowed producer receiver are rejected before native input',async()=>{
  for(const operation of [x=>x.upload.end(),x=>x.upload.write.call({},Buffer.from('%PDF-test'))]){
    const x=fixture();assert.throws(()=>operation(x));await tick();assert.equal(x.counts().nativeWrites,0);x.scope.close();
  }
});

test('foreign slot replacement is preserved and no hook restoration success is claimed',async()=>{
  const x=fixture();await x.scope.run(Buffer.from('%PDF-test'));const foreign=()=>{};
  Object.defineProperty(x.upload,'write',{value:foreign,configurable:true});assert.throws(()=>x.scope.close());
  assert.equal(x.upload.write,foreign);assert.equal(x.scope.diagnostic().restorationConflict,true);noCredit(x.scope);
});

test('non-Writable, custom public writer and already-used Writable are denied without invoking foreign code',()=>{
  let calls=0;for(const upload of [{},Object.assign(new Writable({write(c,e,cb){cb();}}),{write(){calls++;}}),
    new Writable({write(c,e,cb){cb();},destroy(){calls++;}})]){
    assert.throws(()=>prepare({upload,onFailure:()=>{},enter:fn=>fn()}));
  }
  assert.equal(calls,0);const x=fixture();assert.throws(()=>prepare({upload:x.upload,onFailure:()=>{},enter:fn=>fn()}));
  x.scope.abort(Error('test scope cancelled'));
});
