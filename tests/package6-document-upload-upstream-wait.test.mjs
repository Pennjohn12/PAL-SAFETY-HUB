import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createDocumentUploadUpstreamWait as prepare} from '../tools/package6-document-upload-upstream-wait-source.mjs';
function fixture(){
  const upload=new EventEmitter(),failures=[];let originalCalls=0;
  Object.assign(upload,{writeBuffers:[],upstreamEnded:false,async waitForNextChunk(){originalCalls++;throw Error('original waiter must not run');}});
  const original=Object.getOwnPropertyDescriptor(upload,'waitForNextChunk');
  const scope=prepare({upload,onFailure:error=>failures.push(error),permit:()=>true});
  return {upload,scope,failures,original,originalCalls:()=>originalCalls};
}
function close(x){x.scope.close();assert.deepEqual(Object.getOwnPropertyDescriptor(x.upload,'waitForNextChunk'),x.original);
  assert.equal(x.scope.diagnostic().ownedListeners,0);assert.equal(x.originalCalls(),0);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','uploadClosureProven'])assert.equal(x.scope.diagnostic()[key],false);}

test('buffer-before-end behavior is preserved without consuming buffers or calling the inaccessible original waiter',async()=>{
  const x=fixture(),bytes=Buffer.from('%PDF-test');x.upload.writeBuffers.push(bytes);x.upload.upstreamEnded=true;
  assert.equal(await x.upload.waitForNextChunk(),true);assert.equal(x.upload.writeBuffers[0],bytes);
  x.upload.writeBuffers.length=0;assert.equal(await x.upload.waitForNextChunk(),false);assert.equal(x.scope.diagnostic().pendingWaits,0);close(x);
});

test('data and upstream-end notifications resolve the owned waiter and remove only its listeners',async()=>{
  for(const dataAtEnd of [false,true]){
    const x=fixture(),foreign=()=>{};for(const event of ['wroteToChunkBuffer','upstreamFinished','error','close'])x.upload.on(event,foreign);
    const first=x.upload.waitForNextChunk();x.upload.writeBuffers.push(Buffer.from('a'));x.upload.emit('wroteToChunkBuffer');
    assert.equal(await first,true);assert.equal(x.upload.listenerCount('wroteToChunkBuffer'),1);assert.equal(x.upload.listenerCount('upstreamFinished'),1);
    x.upload.writeBuffers.length=0;const second=x.upload.waitForNextChunk();x.upload.upstreamEnded=true;
    if(dataAtEnd)x.upload.writeBuffers.push(Buffer.from('b'));x.upload.emit('upstreamFinished');
    assert.equal(await second,dataAtEnd);close(x);
    for(const event of ['wroteToChunkBuffer','upstreamFinished','error','close'])assert.deepEqual(x.upload.listeners(event),[foreign]);
  }
});

test('abort, original error, or close reject a pending wait and remove only owned wait listeners',async()=>{
  for(const kind of ['abort','error','close']){
    const x=fixture(),primary=Error(kind),foreign=()=>{};x.upload.on('wroteToChunkBuffer',foreign);
    const p=x.upload.waitForNextChunk(),late=x.upload.listeners('wroteToChunkBuffer').at(-1);
    if(kind==='abort')x.scope.abort(primary);else x.upload.emit(kind,primary);
    await assert.rejects(p,error=>kind==='close'?error.message==='P6_UPLOAD_UPSTREAM_WAIT_DENIED':error===primary);
    assert.equal(x.scope.diagnostic().pendingWaits,0);assert.equal(x.failures.length,1);
    x.upload.writeBuffers.push(Buffer.from('late'));late();x.upload.emit('wroteToChunkBuffer');
    await assert.rejects(x.upload.waitForNextChunk());assert.equal(x.failures.length,1);
    assert.deepEqual(x.upload.listeners('wroteToChunkBuffer'),[foreign]);close(x);
  }
});

test('data followed by abort never opens a later read and retains the first original failure',async()=>{
  const x=fixture(),primary=Error('original'),later=Error('later');const p=x.upload.waitForNextChunk();
  x.upload.writeBuffers.push(Buffer.from('data'));x.upload.emit('wroteToChunkBuffer');x.scope.abort(primary);x.upload.emit('error',later);
  assert.equal(await p,true);await assert.rejects(x.upload.waitForNextChunk(),error=>error===primary);
  assert.deepEqual(x.failures,[primary]);close(x);
});

test('concurrent waits fail both without leaking listeners or starting an unowned wait',async()=>{
  const x=fixture(),first=x.upload.waitForNextChunk(),second=x.upload.waitForNextChunk();
  await assert.rejects(first,/P6_UPLOAD_UPSTREAM_WAIT_DENIED/);await assert.rejects(second,/P6_UPLOAD_UPSTREAM_WAIT_DENIED/);
  assert.equal(x.scope.diagnostic().pendingWaits,0);assert.equal(x.upload.listenerCount('wroteToChunkBuffer'),0);close(x);
});

test('premature close cancels pending work but does not manufacture successful completion',async()=>{
  const x=fixture(),p=x.upload.waitForNextChunk();assert.throws(()=>x.scope.close());
  await assert.rejects(p,/P6_UPLOAD_UPSTREAM_WAIT_DENIED/);assert.equal(x.scope.diagnostic().disposed,false);close(x);
});

test('closed upload refuses future reads; foreign replacement and false end cannot be credited',async()=>{
  const x=fixture();x.upload.emit('close');await assert.rejects(x.upload.waitForNextChunk());close(x);
  const y=fixture(),p=y.upload.waitForNextChunk(),foreign=async()=>false;
  Object.defineProperty(y.upload,'waitForNextChunk',{value:foreign,configurable:true});y.upload.emit('wroteToChunkBuffer');
  await assert.rejects(p);assert.throws(()=>y.scope.close());assert.equal(y.upload.waitForNextChunk,foreign);
  assert.equal(y.scope.diagnostic().restorationConflict,true);
  const z=fixture(),q=z.upload.waitForNextChunk();z.upload.emit('upstreamFinished');await assert.rejects(q);close(z);
});

test('bad receiver, non-current permit and state accessors fail without invoking supplied getters',async()=>{
  const x=fixture();await assert.rejects(x.upload.waitForNextChunk.call({}));close(x);
  const y=fixture();let getters=0;Object.defineProperty(y.upload,'writeBuffers',{get(){getters++;return [];},configurable:true});
  await assert.rejects(y.upload.waitForNextChunk());assert.equal(getters,0);close(y);
  const upload=new EventEmitter();Object.assign(upload,{writeBuffers:[],upstreamEnded:false,async waitForNextChunk(){}});
  const scope=prepare({upload,onFailure:()=>{},permit:()=>false});await assert.rejects(upload.waitForNextChunk());scope.close();
});
