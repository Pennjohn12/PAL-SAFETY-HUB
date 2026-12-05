// Memory model + retained TEXT only. No SDK body/import, native loader, network,
// emulator, auth discovery, node-fetch or real storage is executed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {Readable,Writable} from 'node:stream';
import {prepareDocumentFlowStorageUploadHost,reviewDocumentStorageUploadHostSources} from '../tools/package6-document-flow-runtime-storage-upload-host-source.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const hash=v=>createHash('sha256').update(v).digest('hex'),url=p=>pathToFileURL(path.join(root,p)).href;
const parent='tests/package6-document-observed-put-journey-integration.test.mjs';
let text=fs.readFileSync(path.join(root,parent),'utf8');
assert.equal(hash(text),'33983e1e76ca2398d80757ccc5c5d735b59c82f66f8b991c3bb52a684b1f1e1d');
const cutoff=text.indexOf("test('observed PUT advances");assert.ok(cutoff>0);
text=text.slice(0,cutoff).replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>"from '"+url('tools/'+name)+"'");
const {capturedFixture,attachMetadataCopy,journey}=await import('data:text/javascript;base64,'+Buffer.from(text+'\nexport {capturedFixture,attachMetadataCopy,journey};').toString('base64'));
const shapeText=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-put-observer-source.test.mjs'),'utf8');
assert.equal(hash(shapeText),'55d5bd513530fd407bdef5c98fb4a40dbef346dc14922488d354206cae2325b4');
const a=shapeText.indexOf('class MemoryBody {'),b=shapeText.indexOf('async function fixture(',a);assert.ok(a>0&&b>a);
const retained=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/resumable-upload.js');
assert.equal(reviewDocumentStorageUploadHostSources({'resumable-upload.js':retained}).sourceReviewed,true);
function once(s,from,to){assert.equal(s.split(from).length,2);return s.replace(from,()=>to);}
function model(captured){
  let shape=shapeText.slice(a,b).replaceAll('\r\n','\n');
  shape=once(shape,'constructor(){\n    super({autoDestroy:true,emitClose:true});','constructor(cfg){\n    super(cfg);\n    captured.config=cfg;captured.upload=this;\n    Object.assign(this,{authClient:cfg.authClient,uri:cfg.uri,bucket:cfg.bucket,file:cfg.file,contentLength:Number(cfg.metadata.contentLength),offset:cfg.offset,isPartialUpload:cfg.isPartialUpload,chunkSize:undefined,userProject:undefined,numBytesWritten:0,numRetries:0,customRequestOptions:cfg.customRequestOptions,retryOptions:cfg.retryOptions});');
  shape=once(shape,'const requestStream=new MemoryBody();',
    'const upstream=this.upstreamIterator(this.contentLength),upload=this;\n    const requestStream=new Readable({async read(){const result=await upstream.next();if(result.value){upload.numBytesWritten+=result.value.length;upload.numChunksReadInRequest++;this.push(result.value);}if(result.done)this.push(null);}});');
  return new Function('EventEmitter','Writable','Readable','captured',shape+'\nreturn {Upload:SourceShapedWritableUpload,Response:SourceShapedResponse};')(EventEmitter,Writable,Readable,captured);
}
function attachHost(x,options={}){
  const original=x.f.put.bind(x.f),captured={};const classes=model(captured);
  x.f.put=async(uri,bytes,type)=>{
    const {plan,sessionEvidence}=x.objects;
    const client={async request(request){
      captured.calls=(captured.calls??0)+1;
      assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.events.at(-1),'journal-fsync');
      for await(const unused of request.body)void unused;
      const raw=await original(uri,bytes,type,'SYNTHETIC_TERMINAL_RESOURCE');
      if(options.lost)throw options.lost;
      options.afterPut?.(classes,captured);
      return new classes.Response({...request,url:new URL(request.url)},raw.data,raw.status);
    }};
    const modules={'resumable-upload.js':{Upload:classes.Upload}};
    options.beforePrepare?.(modules,sessionEvidence,captured);
    const args={plan,journal:x.journal,sessionEvidence,authClient:client,responsePrototype:classes.Response.prototype};
    x.storageHost=options.hostFor?options.hostFor(modules,args):prepareDocumentFlowStorageUploadHost({...args,modules});
    options.beforeRun?.(classes,captured,x.storageHost);
    await x.storageHost.run();x.objects.putReceipt=x.storageHost.diagnostic().observer.receipt;
    return {status:200};
  };
  return {captured,classes};
}
function finish(x){x.storageHost.close();x.objects.bridge.close();for(const observer of x.sessionObservers)observer.close();x.close();}

test('collected constructor + exact public-writer config advances the same current application journey',async()=>{
  const x=await capturedFixture();attachMetadataCopy(x);const {captured}=attachHost(x);
  const approval=await journey(x);await x.ledger.validate();
  assert.equal(x.ledger.diagnostic().applicationWrites,31);assert.equal(x.ledger.diagnostic().trackedPaths,13);assert.equal(x.ledger.diagnostic().auditPaths,8);
  assert.equal(x.lines.length,41);assert.equal(x.journal.diagnostic().pending,0);assert.equal(x.f.objectEntries().length,2);
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+approval.approvalId).state,'consumed');
  assert.equal(captured.calls,1);assert.equal(captured.config.offset,0);assert.equal(captured.config.retryOptions.autoRetry,false);
  assert.equal(captured.config.retryOptions.maxRetries,0);assert.equal(captured.config.autoDestroy,true);assert.equal(captured.config.emitClose,true);
  assert.equal(Object.hasOwn(captured.config,'apiEndpoint'),false);assert.equal(Object.hasOwn(captured.config,'key'),false);
  assert.equal(captured.upload.statusQueries,undefined);const d=x.storageHost.diagnostic();assert.equal(d.observer.publicWriter.starts,1);assert.equal(d.localStreamClosed,true);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','responseProvenanceQualified','transportQualified','checksumVerificationProven'])assert.equal(d[key],false);
  assert.equal(JSON.stringify(d).includes(captured.config.uri),false);finish(x);assert.equal(x.storageHost.diagnostic().closed,true);
});

test('lost native-shaped acknowledgement retains original error and blocks every downstream release',async()=>{
  const lost=Error('synthetic lost acknowledgement'),x=await capturedFixture();attachMetadataCopy(x);attachHost(x,{lost});
  await assert.rejects(journey(x),error=>error===lost);await new Promise(r=>setImmediate(r));
  assert.equal(x.f.counts().puts,1);assert.equal(x.f.counts().copies,0);assert.equal(x.f.counts().metadataUpdates,0);
  assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.storageHost.diagnostic().observer.receipt,null);
  assert.equal(x.storageHost.diagnostic().localStreamClosed,true);assert.throws(()=>x.storageHost.close());assert.equal(x.storageHost.diagnostic().closed,true);
});

test('module/prototype drift before start or after PUT cannot produce downstream success',async()=>{
  for(const when of ['beforeRun','afterPut']){
    const x=await capturedFixture();attachMetadataCopy(x);
    const {classes,captured}=attachHost(x,{[when](classes){classes.Upload.prototype.unapproved=true;}});
    await assert.rejects(journey(x));await new Promise(r=>setImmediate(r));
    assert.equal(x.f.counts().copies,0);assert.equal(x.f.counts().metadataUpdates,0);
    assert.equal(captured.calls??0,when==='beforeRun'?0:1);assert.equal(x.storageHost.diagnostic().unsafe,true);
    assert.equal(x.storageHost.diagnostic().localStreamClosed,true);
    assert.throws(()=>x.storageHost.close());assert.equal(x.storageHost.diagnostic().closed,true);
    delete classes.Upload.prototype.unapproved;
  }
});

test('foreign constructor identity and wrong session stop before any writer or auth dispatch',async()=>{
  for(const change of [(modules)=>{modules['resumable-upload.js'].Upload=class extends Writable{};},
    (_,session)=>{session.returnedUri+='foreign';}]){
    const x=await capturedFixture();attachMetadataCopy(x);const {captured}=attachHost(x,{beforePrepare:change});
    await assert.rejects(journey(x));assert.equal(captured.calls??0,0);assert.equal(captured.upload,undefined);assert.equal(x.f.counts().puts,0);
  }
});

export {capturedFixture,attachMetadataCopy,journey,attachHost,finish};

