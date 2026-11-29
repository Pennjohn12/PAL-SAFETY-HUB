import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {Writable} from 'node:stream';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const url=p=>pathToFileURL(path.join(root,p)).href;
const hash=v=>createHash('sha256').update(v).digest('hex');
const {createDocumentFlowPutObserverPreparation:createObserver,DOCUMENT_PUT_OBSERVER_SOURCE:source}=await import(url('tools/package6-document-flow-runtime-put-observer-source.mjs'));
const {prepareDocumentFlowObjectPlan}=await import(url('tools/package6-document-flow-runtime-object-plan.mjs'));
// Reuse the current issuer + session observer + same journal, without running
// their old suites. No second grant path or disconnected PUT ledger is made.
const observerTests=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-session-observer-source.test.mjs'),'utf8');
assert.equal(hash(observerTests),'3daf4e0459d3831f04525899b3e8915d68245c55cca792869e03afab85bd68fe');
const start=observerTests.indexOf('async function journeyFixture('),end=observerTests.indexOf("test('journey actual issuer",start);assert.ok(start>0&&end>start);
const helper=observerTests.slice(start,end).replace("import('./helpers/package6-document-hook-host-fixture.mjs')",`import('${url('tests/helpers/package6-document-hook-host-fixture.mjs')}')`);
const {journeyFixture}=await import('data:text/javascript;base64,'+Buffer.from(`
import assert from 'node:assert/strict';
import {prepareDocumentFlowJourneyPlan} from '${url('tools/package6-document-flow-runtime-plan.mjs')}';
import {createDocumentFlowJourneyJournal} from '${url('tools/package6-document-flow-runtime-journal.mjs')}';
import {createDocumentFlowJourneySessionObserverPreparation} from '${url('tools/package6-document-flow-runtime-session-observer-source.mjs')}';
const uri='https://storage.googleapis.com/upload/storage/v1/b/synthetic-observer-source/o?upload_id=private-model-session';
const invocation='12345678-1234-4567-89ab-123456789abc',digest='a'.repeat(64);
${helper}\nexport {journeyFixture};`).toString('base64'));

const retainedRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
const retained=fs.readFileSync(retainedRoot+'@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/resumable-upload.js','utf8');
assert.equal(hash(retained),source.resumableSha256);
const gaxios=fs.readFileSync(retainedRoot+'gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js','utf8');
assert.equal(hash(gaxios),source.gaxiosSha256);
const fetchResponse=fs.readFileSync(retainedRoot+'node-fetch@3.3.2/node_modules/node-fetch/src/response.js','utf8');
assert.equal(hash(fetchResponse),source.nodeFetchResponseSha256);
// Source-derived memory shapes ONLY. No SDK module/literal is evaluated. These
// reproduce the retained single-chunk order and native Promise/error semantics;
// stream/network, checksums, auth refresh, retries and durability remain unproven.
class MemoryBody {
  constructor(){this.chunks=[];this.ended=false;}
  push(chunk){if(chunk===null)this.ended=true;else this.chunks.push(chunk);return false;}
}
const internals=Symbol('Response internals');
class SourceShapedResponse {
  constructor(config,data,status=200){this[internals]={url:String(config.url),status,counter:0};this.config=config;this.data=data;}
  get status(){return this[internals].status;}
  get url(){return this[internals].url||'';}
  get redirected(){return this[internals].counter>0;}
}
class SourceShapedUpload extends EventEmitter {
  async startUploading(){
    this.numChunksReadInRequest=0;
    if(!this.offset)this.offset=0;
    const requestStream=new MemoryBody();
    const headers={'Content-Range':`bytes ${this.offset}-*/${this.contentLength}`};
    const reqOpts={method:'PUT',url:this.uri,headers,body:requestStream};
    this.beforeRequest?.(reqOpts);
    try{
      const resp=await this.makeRequestStream(reqOpts);
      if(resp)await this.responseHandler(resp);
    }catch(e){
      if(this.retryOptions.retryableErrorFn(e)){this.retryAttempt=e;return;}
      this.destroy(e);
    }
  }
  async makeRequestStream(reqOpts){
    const controller=new AbortController();
    const errorCallback=()=>controller.abort();this.once('error',errorCallback);
    reqOpts.signal=controller.signal;reqOpts.validateStatus=()=>true;
    const combinedReqOpts={...this.customRequestOptions,...reqOpts,headers:{...this.customRequestOptions.headers,...reqOpts.headers}};
    this.beforeAuth?.(combinedReqOpts);
    // Splitting the retained await expression lets this memory fixture verify
    // identity of the promise returned through the guard, not just its value.
    const nativeRequest=this.authClient.request(combinedReqOpts);
    this.returnedAuthPromise=nativeRequest;
    const res=await nativeRequest;
    const successfulRequest=this.onResponse(res);
    this.removeListener('error',errorCallback);
    return successfulRequest?res:null;
  }
  onResponse(resp){this.emit('response',resp);return true;}
  async responseHandler(resp){
    if(resp.data.error){this.destroy(resp.data.error);return;}
    await this.waitForNextChunk();
    if(resp.status>=200&&resp.status<300){
      resp.data.size=Number(resp.data.size);
      this.emit('metadata',resp.data);this.emit('uploadFinished');
    }else if(this.isPartialUpload&&resp.status===308){this.emit('uploadFinished');}
    else this.destroy(Error('Upload failed'));
  }
  async waitForNextChunk(){return false;}
  destroy(error){this.destroyedError=error;}
}
// Native-shaped public producer behavior, with REAL built-in Writable callback
// ordering. SDK source is still only read as text, never evaluated/imported.
class SourceShapedWritableUpload extends Writable {
  constructor(){
    super({autoDestroy:true,emitClose:true});this.writeBuffers=[];this.upstreamEnded=false;
    this.once('writing',()=>{this.continueUploading().catch(error=>this.destroy(error));});
  }
  async continueUploading(){
    if(this.offset===undefined||this.offset===null){this.statusQueries=(this.statusQueries??0)+1;throw Error('unexpected status query');}
    return this.startUploading();
  }
  _write(chunk,encoding,callback){
    this.emit('writing');this.writeBuffers.push(chunk);this.once('readFromChunkBuffer',callback);
    process.nextTick(()=>this.emit('wroteToChunkBuffer'));
  }
  _final(callback){
    this.upstreamEnded=true;this.once('uploadFinished',callback);
    process.nextTick(()=>{this.emit('upstreamFinished');this.emit('writing');});
  }
  *pullFromChunkBuffer(limit){
    while(limit){let chunk=this.writeBuffers.shift();if(!chunk)break;
      if(chunk.length>limit){this.writeBuffers.unshift(chunk.subarray(limit));chunk=chunk.subarray(0,limit);}
      limit-=chunk.length;yield chunk;this.emit('readFromChunkBuffer');
    }
  }
  async *upstreamIterator(limit){
    while(limit&&await this.waitForNextChunk())for(const chunk of this.pullFromChunkBuffer(limit)){limit-=chunk.length;yield chunk;}
  }
  startUploading(){return Reflect.apply(SourceShapedUpload.prototype.startUploading,this,[]);}
  makeRequestStream(request){return Reflect.apply(SourceShapedUpload.prototype.makeRequestStream,this,[request]);}
  onResponse(response){return Reflect.apply(SourceShapedUpload.prototype.onResponse,this,[response]);}
  responseHandler(response){return Reflect.apply(SourceShapedUpload.prototype.responseHandler,this,[response]);}
  async waitForNextChunk(){throw Error('unowned wait must not run');}
}
async function fixture(options={}) {
  const s=await journeyFixture(),grant=await s.host.issue();
  const plan=prepareDocumentFlowObjectPlan({journeyPlan:s.host.plan,authorizationId:grant.authorizationId});
  const {validateStatus,...request}=s.raw;
  const sessionEvidence={request,response:{status:200,locationHeaders:[{name:'Location',value:grant.uploadUrl}]},returnedUri:grant.uploadUrl};
  const upload=new SourceShapedUpload();let raw,dispatches=0,lastNativePromise;
  const authClient={request(q){
    dispatches++;assert.equal(this,authClient);assert.equal(s.journal.diagnostic().pending,1);
    assert.equal(s.host.events.at(-1),'journal-fsync');
    const promise=(async()=>{
      if(options.beforePump)await options.beforePump(q,upload);
      for(const chunk of options.chunks??[Buffer.from('%PDF-'),Buffer.from('test')]){
        upload.numChunksReadInRequest++;upload.numBytesWritten+=chunk.length;
        assert.equal(q.body.push(chunk),false);
      }
      if(!options.skipEnd)q.body.push(null);
      if(options.reject)throw options.reject;
      const config={...q,url:new URL(q.url)};
      const data={kind:'storage#object',bucket:plan.objects[0].bucket,name:plan.objects[0].path,generation:'100',metageneration:'1',size:'9',
        contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',contentDisposition:'attachment; filename="synthetic-document.pdf"',
        metadata:{palUploadAuthorization:grant.authorizationId,palSecurityStatus:'quarantine'}};
      raw=new SourceShapedResponse(config,data,options.status??200);options.changeRaw?.(raw);
      return raw;
    })();lastNativePromise=promise;return promise;
  }};
  Object.assign(upload,{authClient,uri:grant.uploadUrl,bucket:plan.objects[0].bucket,file:plan.objects[0].path,contentLength:9,
    offset:0,isPartialUpload:false,chunkSize:undefined,userProject:undefined,numBytesWritten:0,numRetries:0,
    customRequestOptions:{},retryOptions:{autoRetry:false,maxRetries:0,retryableErrorFn:()=>false}});
  options.changeUpload?.(upload);
  const args={plan,journal:s.journal,sessionEvidence,upload,authClient,responsePrototype:SourceShapedResponse.prototype};
  return {s,plan,grant,upload,authClient,args,raw:()=>raw,dispatches:()=>dispatches,lastNativePromise:()=>lastNativePromise,
    observer:options.prepare===false?null:createObserver(args)};
}
const planned=x=>x.s.host.lines.map(JSON.parse).filter(r=>r.kind==='PLANNED_OBJECT_SOURCE_PUT');
async function run(x){const result=await x.observer.runStartUploading();await Promise.resolve();return result;}
function unsafe(x,pending=1){assert.equal(x.observer.diagnostic().unsafe,true);assert.equal(x.s.journal.diagnostic().pending,pending);assert.throws(()=>x.observer.close());}

test('retained source confirms real request order, Response class and pre-normalization boundary',()=>{
  for(const fragment of ['const resp = await this.makeRequestStream(reqOpts);','await this.responseHandler(resp);',
    'const res = await this.authClient.request(combinedReqOpts);','const successfulRequest = this.onResponse(res);',
    'resp.data.size = Number(resp.data.size);','requestStream.push(result.value);','(await this.getAndSetOffset())'])assert.ok(retained.includes(fragment));
  assert.ok(gaxios.includes("(await import('node-fetch')).default"));assert.ok(gaxios.includes('return Object.assign(res, { config, data });'));
  assert.match(fetchResponse,/get status\(\)\s*\{\s*return this\[INTERNALS\]\.status;/);
});

test('same current journal admits request before dispatch and records raw string version before native mutation',async()=>{
  const x=await fixture();let finished=0;x.upload.on('uploadFinished',()=>finished++);
  assert.equal(await run(x),undefined);assert.equal(x.dispatches(),1);assert.equal(finished,1);
  assert.equal(x.raw().data.size,9);const d=x.observer.diagnostic();assert.equal(d.modelAssociationMatched,true);assert.equal(d.rawResponseCaptured,true);
  assert.equal(d.receipt.generation,'100');assert.equal(d.receipt.metageneration,'1');assert.equal(d.suppliedBytes,9);assert.equal(d.streamEndObserved,true);
  assert.equal(x.s.journal.diagnostic().pending,0);assert.equal(x.s.journal.diagnostic().observedObjectEvents,2);assert.equal(planned(x).length,1);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','wireConsumptionProven','streamClosureProven'])assert.equal(d[key],false);
  const safe=JSON.stringify([d,x.s.host.lines]);for(const secret of [x.grant.uploadUrl,'%PDF-test','private-model-session'])assert.equal(safe.includes(secret),false);
  x.observer.close();assert.equal(x.observer.diagnostic().hooksRestored,true);
  assert.equal(x.upload.startUploading,SourceShapedUpload.prototype.startUploading);assert.equal(Object.hasOwn(x.authClient,'request'),true);
});

test('raw response changed by onResponse cannot be credited from later normalized metadata',async()=>{
  const x=await fixture();x.upload.on('response',r=>{r.data.size=9;});await run(x);unsafe(x);assert.equal(x.observer.diagnostic().receipt,null);
});

test('partial 308, error body and lost acknowledgement stay pending without retry or event credit',async()=>{
  const lost=Error('private lost acknowledgement');
  for(const options of [{status:308},{status:500},{changeRaw:r=>{r.data.error='private server error';}},{reject:lost}]){
    const x=await fixture(options);let finished=0;x.upload.on('uploadFinished',()=>finished++);await run(x);
    assert.equal(x.dispatches(),1);assert.equal(finished,0);unsafe(x);
    if(options.reject)assert.equal(x.upload.destroyedError,lost);
    assert.equal(x.observer.diagnostic().receipt,null);
  }
});

test('unknown offset, partial mode, retries and already-used uploads are rejected without status or data requests',async()=>{
  for(const change of [u=>u.offset=undefined,u=>u.offset=1,u=>u.isPartialUpload=true,u=>u.chunkSize=9,
    u=>u.retryOptions.autoRetry=true,u=>u.retryOptions.maxRetries=1,u=>u.numBytesWritten=1,u=>u.customRequestOptions={redirect:'follow'}]){
    const x=await fixture({prepare:false,changeUpload:change});assert.throws(()=>createObserver(x.args));assert.equal(x.dispatches(),0);assert.equal(planned(x).length,0);
  }
});

test('wrong request URI or body substitution is stopped before auth dispatch',async()=>{
  for(const setup of [u=>u.beforeRequest=q=>q.url+='other',u=>u.beforeRequest=q=>q.method='POST',
    u=>u.beforeAuth=q=>q.body=new MemoryBody(),u=>u.beforeAuth=q=>q.url+='other']){
    const x=await fixture();setup(x.upload);await run(x);assert.equal(x.dispatches(),0);
    unsafe(x,planned(x).length?1:0);
  }
});

test('wrong, missing and excess supplied bytes never settle fixed nine-byte intent',async()=>{
  for(const options of [{chunks:[Buffer.from('%PDF-evil')]},{chunks:[Buffer.from('%PDF-test-more')]},
    {chunks:[Buffer.from('%PDF')]},{skipEnd:true}]){
    const x=await fixture(options);await run(x);unsafe(x);assert.equal(x.observer.diagnostic().receipt,null);
  }
});

test('response must carry original request body/session and exact class without redirect',async()=>{
  for(const changeRaw of [r=>r.config.body=new MemoryBody(),r=>r.config.url=new URL('https://storage.googleapis.com/other'),
    r=>r[internals].url+='other',r=>r[internals].counter=1,r=>Object.defineProperty(r,'status',{value:200}),
    r=>r.data.metadata.palSecurityStatus='clean',r=>r.data.generation='0']){
    const x=await fixture({changeRaw});await run(x);unsafe(x);assert.equal(x.observer.diagnostic().receipt,null);
  }
});

test('concurrent or nested invocation is terminal and does not create a second PUT',async()=>{
  let release;const gate=new Promise(resolve=>release=resolve);
  const x=await fixture({beforePump:()=>gate});const first=x.observer.runStartUploading();
  assert.throws(()=>x.observer.runStartUploading());release();await first;assert.equal(x.dispatches(),1);unsafe(x);
  const y=await fixture({beforePump:(_,u)=>{u.startUploading();}});await run(y);assert.equal(y.dispatches(),1);unsafe(y);
});

test('native-shaped auth Promise and receiver are preserved; rejected error identity is unchanged',async()=>{
  const x=await fixture();
  const proto=SourceShapedUpload.prototype.makeRequestStream;
  x.upload.beforeAuth=()=>{};
  await run(x);assert.equal(x.upload.returnedAuthPromise,x.lastNativePromise());
  assert.equal(x.upload.destroyedError,undefined);assert.equal(SourceShapedUpload.prototype.makeRequestStream,proto);x.observer.close();
  const boom=Error('exact native rejection');const y=await fixture({reject:boom});await run(y);assert.equal(y.upload.destroyedError,boom);unsafe(y);
});

test('close while native request pending cannot claim transport closure and preserves unresolved intent',async()=>{
  let release;const gate=new Promise(resolve=>release=resolve);const x=await fixture({beforePump:()=>gate});
  const p=x.observer.runStartUploading();assert.throws(()=>x.observer.close());assert.equal(x.observer.diagnostic().streamClosureProven,false);
  release();await p;assert.equal(x.s.journal.diagnostic().pending,1);assert.equal(x.observer.diagnostic().modelAssociationMatched,false);
});

test('late retained guard and foreign replacement cannot be mistaken for restored ownership',async()=>{
  const x=await fixture(),late=x.authClient.request;await run(x);x.observer.close();
  const successor=await fixture({prepare:false});successor.args.authClient=x.authClient;successor.upload.authClient=x.authClient;
  successor.observer=createObserver(successor.args);
  assert.throws(()=>late.call(x.authClient,{}));
  assert.equal(x.observer.diagnostic().unsafe,true);assert.equal(x.s.journal.diagnostic().unsafe,true);
  assert.throws(()=>successor.observer.runStartUploading());assert.equal(successor.dispatches(),0);unsafe(successor,0);
  const y=await fixture();await run(y);const foreign=()=>{};Object.defineProperty(y.upload,'responseHandler',{value:foreign,configurable:true});
  assert.throws(()=>y.observer.close());assert.equal(y.upload.responseHandler,foreign);assert.equal(y.observer.diagnostic().hooksRestored,false);
});

test('a swallowed native failure and response-handler failure never become successful start completion',async()=>{
  const x=await fixture();x.upload.on('metadata',()=>{throw Error('downstream metadata listener');});await run(x);
  unsafe(x,0);assert.equal(x.observer.diagnostic().modelAssociationMatched,false);assert.equal(x.observer.diagnostic().streamClosureProven,false);
});

test('configuration drift and extra native-shaped request cannot settle an admitted intent',async()=>{
  const x=await fixture({changeRaw:()=>{x.upload.numRetries=1;}});await run(x);unsafe(x);
  const y=await fixture({beforePump:(_,u)=>{u.authClient.request({});}});await run(y);assert.equal(y.dispatches(),1);unsafe(y);
});

test('unqualified response accessors, proxies and oversized data are rejected without invoking unknown getters',async()=>{
  let getterCalls=0;
  const x=await fixture({changeRaw:r=>Object.defineProperty(r,'data',{get(){getterCalls++;return {};},configurable:true})});
  await run(x);unsafe(x);assert.equal(getterCalls,0);
  const y=await fixture({changeRaw:r=>{r.data.extra={a:'a'.repeat(8192),b:'b'.repeat(8192),c:'c'};}});await run(y);unsafe(y);
  const z=await fixture({prepare:false});z.args.upload=new Proxy(z.upload,{get(){throw Error('proxy touched');}});
  assert.throws(()=>createObserver(z.args),/P6_DOCUMENT_PUT_OBSERVER_DENIED/);assert.equal(z.dispatches(),0);
});
