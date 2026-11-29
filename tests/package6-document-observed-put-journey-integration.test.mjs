// The new PUT observer in the existing complete app fixture, not another fake
// backend and not a native SDK / browser / HTTP acceptance run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {Readable,Writable} from 'node:stream';
import {createDocumentFlowPutObserverPreparation} from '../tools/package6-document-flow-runtime-put-observer-source.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=v=>createHash('sha256').update(v).digest('hex');
const parent=path.join(root,'tests/package6-document-captured-journey-integration.test.mjs');
let source=fs.readFileSync(parent,'utf8');
assert.equal(hash(source),'a358fdaad43c8418bae9226c803c9ba27739f7f0fefd0f74d131065257c9dcae');
const end=source.indexOf("test('session-only integration");assert.ok(end>0);
// Leave the parent's literal 'import.meta.url' replacement rule untouched: it
// applies to its own nested factory fixture, not to this module's location.
source=source.slice(0,end)
  .replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${pathToFileURL(path.join(root,'tools',name)).href}'`);
const {capturedFixture,attachMetadataCopy,journey,compareObjects}=await import('data:text/javascript;base64,'+
  Buffer.from(source+'\nexport {capturedFixture,attachMetadataCopy,journey,compareObjects};').toString('base64'));

// Reuse the source-derived Upload/Response memory shapes that were checked
// against pinned retained text in the observer test. Its tests are not run.
const shapeText=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-put-observer-source.test.mjs'),'utf8');
assert.equal(hash(shapeText),'55d5bd513530fd407bdef5c98fb4a40dbef346dc14922488d354206cae2325b4');
const a=shapeText.indexOf('class MemoryBody {'),b=shapeText.indexOf('async function fixture(',a);assert.ok(a>0&&b>a);
const shapes=shapeText.slice(a,b);
assert.equal(shapes.split('const requestStream=new MemoryBody();').length,2);
const {MemoryBody,SourceShapedResponse,SourceShapedUpload,SourceShapedWritableUpload}=new Function('EventEmitter','Writable',
  shapes.replace('const requestStream=new MemoryBody();','const requestStream=this.bodyFactory();')+
  '\nreturn {MemoryBody,SourceShapedResponse,SourceShapedUpload,SourceShapedWritableUpload};')(EventEmitter,Writable);

function attachObservedPut(x,options={}) {
  const original=x.f.put.bind(x.f);
  x.f.put=async(uri,bytes,contentType)=>{
    const {plan,sessionEvidence}=x.objects;let raw,observedRequest;
    const upload=new SourceShapedWritableUpload();x.upload=upload;
    // The retained single-request iterator takes at most contentLength bytes;
    // its next() and responseHandler both use the owned wait method. This is a
    // source-shaped memory iterator, not evaluated dependency code.
    const upstream=upload.upstreamIterator(bytes.length);
    const client={async request(request){
      observedRequest=request;
      assert.equal(this,client);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.events.at(-1),'journal-fsync');
      if(options.consume)await options.consume(request.body,upload);
      else if(options.containAsyncReader){for await(const unused of request.body)void unused;}
      else {
        for(const chunk of [bytes.subarray(0,3),bytes.subarray(3)]) {
          upload.numBytesWritten+=chunk.length;upload.numChunksReadInRequest++;
          request.body.push(chunk);
        }
        request.body.push(null);
      }
      const response=await original(uri,bytes,contentType,'SYNTHETIC_TERMINAL_RESOURCE');
      if(options.lostAcknowledgement)throw options.lostAcknowledgement;
      raw=new SourceShapedResponse({...request,url:new URL(request.url)},response.data,options.status??response.status);
      return raw;
    }};
    Object.assign(upload,{authClient:client,uri,bucket:plan.objects[0].bucket,file:plan.objects[0].path,
      contentLength:bytes.length,offset:0,isPartialUpload:false,chunkSize:undefined,userProject:undefined,
      numBytesWritten:0,numRetries:0,customRequestOptions:{},retryOptions:{autoRetry:false,maxRetries:0,retryableErrorFn:()=>false},
      bodyFactory:options.bodyFactory??(()=>options.containAsyncReader?new Readable({async read(){
        const result=await upstream.next();
        if(result.value){upload.numBytesWritten+=result.value.length;upload.numChunksReadInRequest++;this.push(result.value);}
        if(result.done)this.push(null);
      }}):new MemoryBody())});
    if(options.interruptBeforeEnqueue){
      // Explicit failure injection: stop _write after its real starter event,
      // before its buffer enqueue/callback. Not a native SDK execution claim.
      upload._write=function(){this.emit('writing');};
    }
    if(options.interruptFinal){
      // Explicit interruption at _final, before the native upstreamEnded flag
      // and event. The test never invents end or calls the final callback.
      upload._final=function(){};
    }
    if(options.mutateRaw)upload.on('response',options.mutateRaw);
    const observer=createDocumentFlowPutObserverPreparation({plan,journal:x.journal,sessionEvidence,
      upload,authClient:client,responsePrototype:SourceShapedResponse.prototype,
      containAsyncReader:options.containAsyncReader??false,containUpstreamWait:options.containAsyncReader??false});x.objects.putObserver=observer;
    await observer.runWriteAndEnd(bytes);
    if(upload.errored)throw upload.errored;
    const d=observer.diagnostic();if(d.unsafe||!d.modelAssociationMatched)throw Error('OBSERVED_PUT_NOT_COMPLETED');
    assert.equal(options.containAsyncReader?observedRequest.body.readableEnded:observedRequest.body.ended,true);x.objects.putReceipt=d.receipt;
    // The actual caller still gets status only. Neither this adapter nor the
    // tests substitute a later metadata read for a missing terminal response.
    return {status:raw.status};
  };
}
function noDownstream(x,puts) {
  assert.equal(x.f.counts().puts,puts);assert.equal(x.f.counts().metadataUpdates,0);assert.equal(x.f.counts().copies,0);
  assert.equal(x.f.counts().deleteAttempts,0);assert.equal(x.f.objectEntries().length,puts);
  assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.journal.diagnostic().observedObjectEvents,1);
  assert.equal(x.journal.diagnostic().unsafe,true);assert.equal(x.objects.putObserver.diagnostic().modelAssociationMatched,false);
  assert.equal([...x.records.keys()].some(p=>p.startsWith('sensitiveDownloadApprovals/')),false);
  assert.throws(()=>x.objects.putObserver.close());assert.throws(()=>x.close());
}

test('observed PUT advances the SAME full application journey through independent approval and download authorization',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x);attachObservedPut(x,{containAsyncReader:true});
  const approval=await journey(x);await x.ledger.validate();
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.ledger.diagnostic().trackedPaths,13);
  assert.equal(x.ledger.diagnostic().auditPaths,8);assert.equal(x.journal.diagnostic().plannedWrites,31);
  assert.equal(x.journal.diagnostic().observedObjectEvents,4);assert.equal(x.journal.diagnostic().pending,0);
  assert.equal(x.journal.diagnostic().unsafe,false);assert.equal(x.lines.length,41);assert.equal(x.f.objectEntries().length,2);
  assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().metadataUpdates,1);assert.equal(x.f.counts().copies,1);
  assert.equal(x.f.counts().deleteAttempts,0);assert.equal(x.records.get('sensitiveDownloadApprovals/'+approval.approvalId).state,'consumed');
  assert.deepEqual(compareObjects(x),{contentAndVersionsMatch:true,ownershipCredit:false,cleanupReady:false,executionReady:false});
  const d=x.objects.putObserver.diagnostic();assert.equal(d.rawResponseCaptured,true);assert.equal(d.suppliedBytes,9);
  for(const value of [d,x.scope,x.objects.bridge.diagnostic(),x.sessionObservers[0].diagnostic()])
    for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(value[key],false);
  assert.equal(d.wireConsumptionProven,false);assert.equal(d.streamClosureProven,false);
  assert.equal(d.readerContainment.settled,true);assert.equal(d.readerContainment.bodyCloseObserved,true);
  assert.equal(d.readerContainment.transportClosureProven,false);assert.equal(d.readerContainment.abortRequested,false);
  assert.equal(d.upstreamWait.failed,false);assert.equal(d.upstreamWait.pendingWaits,0);
  assert.equal(d.publicWriter.starts,1);assert.equal(d.publicWriter.writeCalls,1);assert.equal(d.publicWriter.endCalls,1);
  assert.equal(d.publicWriter.writeCallbacks,1);assert.equal(d.publicWriter.endCallbacks,1);assert.equal(d.publicWriter.closed,true);
  assert.equal(x.upload.statusQueries,undefined);assert.equal(d.publicWriter.uploadClosureProven,false);
  assert.equal(x.lines.some(line=>line.includes('%PDF-test')||line.includes('https://upload.example.invalid')),false);
  x.objects.putObserver.close();x.objects.bridge.close();for(const observer of x.sessionObservers)observer.close();x.close();
});

test('lost acknowledgement after the fake object write cannot reach metadata, scanner copy or approval',async()=>{
  const lost=Error('synthetic acknowledgement lost');const x=await capturedFixture();attachMetadataCopy(x);attachObservedPut(x,{containAsyncReader:true,lostAcknowledgement:lost});
  await assert.rejects(journey(x),error=>error===lost);await new Promise(resolve=>setImmediate(resolve));assert.equal(x.upload.errored,lost);noDownstream(x,1);
});

test('partial terminal response and response-listener mutation block downstream release in the full journey',async()=>{
  for(const options of [{status:308},{mutateRaw:r=>{r.data.size=Number(r.data.size);}}]){
    const x=await capturedFixture();attachMetadataCopy(x);attachObservedPut(x,{...options,containAsyncReader:true});await assert.rejects(journey(x));await new Promise(resolve=>setImmediate(resolve));noDownstream(x,1);
  }
});

test('actual memory Readable async push rejection now reaches request failure without the old test-only Promise capture',async()=>{
  let body,errorEvents=0;
  const x=await capturedFixture();attachMetadataCopy(x);
  attachObservedPut(x,{
    containAsyncReader:true,
    bodyFactory(){
      // Exact retained behavior relevant to this failure: _read is async,
      // awaits upstream, then calls requestStream.push(result.value).
      // Readable does not await the return value of its _read callback.
      body=new Readable({async read(){await Promise.resolve();this.push(Buffer.from('bad-bytes'));this.push(null);}});
      body.on('error',()=>errorEvents++);
      return body;
    }
  });
  await assert.rejects(journey(x),/P6_DOCUMENT_PUT_OBSERVER_DENIED/);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(x.upload.errored,body.errored);assert.equal(errorEvents,1);assert.equal(body.destroyed,true);
  const d=x.objects.putObserver.diagnostic();assert.equal(d.rawResponseCaptured,false);assert.equal(d.suppliedBytes,0);
  assert.equal(d.streamClosureProven,false);assert.ok(d.missing.includes('NATIVE_ASYNC_READ_ERROR_CONTAINMENT'));
  assert.equal(d.readerContainment.failed,true);assert.equal(d.readerContainment.abortRequested,true);
  assert.equal(d.readerContainment.pendingReads,0);assert.equal(d.readerContainment.requestSettled,true);
  assert.equal(d.readerContainment.bodyCloseObserved,true);assert.equal(d.readerContainment.settled,true);
  assert.equal(d.readerContainment.transportClosureProven,false);
  noDownstream(x,0);
});

test('closing an active contained journey retains its byte guard until pending reader and request settle',async()=>{
  let body,release,started;const readStarted=new Promise(resolve=>started=resolve),gate=new Promise(resolve=>release=resolve);
  const x=await capturedFixture();attachMetadataCopy(x);
  attachObservedPut(x,{containAsyncReader:true,bodyFactory(){
    body=new Readable({async read(){started();await gate;this.push(Buffer.from('%PDF-test'));this.push(null);}});return body;
  }});
  const journeyResult=journey(x);const rejected=assert.rejects(journeyResult,/P6_DOCUMENT_PUT_OBSERVER_DENIED/);
  await readStarted;const byteGuard=body.push,readGuard=body._read;
  assert.throws(()=>x.objects.putObserver.close());await rejected;await new Promise(resolve=>setImmediate(resolve));
  let d=x.objects.putObserver.diagnostic();assert.equal(d.readerContainment.pendingReads,1);
  assert.equal(d.hooksRestored,false);assert.equal(body.push,byteGuard);assert.equal(body._read,readGuard);
  release();await new Promise(resolve=>setImmediate(resolve));d=x.objects.putObserver.diagnostic();
  assert.equal(d.readerContainment.pendingReads,0);assert.equal(d.readerContainment.settled,true);
  assert.equal(d.suppliedBytes,0);assert.equal(body.readableLength,0);noDownstream(x,0);
  assert.equal(x.objects.putObserver.diagnostic().readerContainment.hooksRestored,true);
});

test('cancelling the actual upstream wait settles the reader without inventing data/end or downstream writes',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x);attachObservedPut(x,{containAsyncReader:true,interruptBeforeEnqueue:true});
  const result=journey(x),rejected=assert.rejects(result,/P6_DOCUMENT_PUT_OBSERVER_DENIED/);
  // Observe entry, rather than assuming resume() has already begun reading.
  for(let i=0;i<30&&!x.objects?.putObserver?.diagnostic().upstreamWait?.pendingWaits;i++)await new Promise(resolve=>setImmediate(resolve));
  assert.equal(x.objects.putObserver.diagnostic().upstreamWait.pendingWaits,1);
  assert.throws(()=>x.objects.putObserver.close());await rejected;await new Promise(resolve=>setImmediate(resolve));
  const d=x.objects.putObserver.diagnostic();assert.equal(d.upstreamWait.pendingWaits,0);assert.equal(d.readerContainment.pendingReads,0);
  assert.equal(d.readerContainment.requestSettled,true);assert.equal(d.readerContainment.bodyCloseObserved,true);
  assert.equal(d.readerContainment.bodyEndObserved,false);assert.equal(x.upload.upstreamEnded,false);assert.equal(d.suppliedBytes,0);
  noDownstream(x,0);assert.equal(x.objects.putObserver.diagnostic().upstreamWait.ownedListeners,0);
});

test('post-response upstream wait is still owned and preserves original error after the PUT was recorded',async()=>{
  const primary=Error('upstream failed after response');const x=await capturedFixture();attachMetadataCopy(x);
  attachObservedPut(x,{containAsyncReader:true,interruptFinal:true});const result=journey(x),rejected=assert.rejects(result,error=>error===primary);
  for(let i=0;i<30&&!(x.objects?.putObserver?.diagnostic().receipt&&x.objects.putObserver.diagnostic().upstreamWait.pendingWaits);i++)await new Promise(resolve=>setImmediate(resolve));
  let d=x.objects.putObserver.diagnostic();assert.ok(d.receipt);assert.equal(d.upstreamWait.pendingWaits,1);
  assert.equal(d.readerContainment.requestSettled,true);assert.equal(d.readerContainment.bodyCloseObserved,true);
  x.upload.emit('error',primary);await rejected;await new Promise(resolve=>setImmediate(resolve));d=x.objects.putObserver.diagnostic();
  assert.equal(x.upload.errored,primary);assert.equal(d.upstreamWait.pendingWaits,0);assert.equal(d.modelAssociationMatched,false);
  assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().metadataUpdates,0);assert.equal(x.f.counts().copies,0);
  assert.equal(x.f.counts().deleteAttempts,0);assert.equal(x.journal.diagnostic().pending,0);assert.equal(x.journal.diagnostic().unsafe,true);
  assert.equal([...x.records.keys()].some(p=>p.startsWith('sensitiveDownloadApprovals/')),false);
  assert.throws(()=>x.objects.putObserver.close());assert.equal(x.objects.putObserver.diagnostic().upstreamWait.ownedListeners,0);assert.throws(()=>x.close());
});
