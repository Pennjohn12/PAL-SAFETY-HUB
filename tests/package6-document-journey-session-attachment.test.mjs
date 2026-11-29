// Current owner/issuer/journal composition; all provider and IO ports are memory
// models. Reuse fixture construction only, never its previous journey tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter,once} from 'node:events';
import {PassThrough} from 'node:stream';
import {buildDocumentJourneySessionAttachmentSource as build} from '../tools/package6-document-journey-session-attachment-source.mjs';
import {buildDocumentJourneyCurrentOwnerSource as previous} from '../tools/package6-document-journey-current-owner-source.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const parent=new URL('./package6-document-journey-current-owner-composition.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');
assert.equal(sha(text),'b407f6bca551f350ff52d956115b5217d1f827c90d2d5f7dacd16a8fd097e021');
const end=text.indexOf("test('current47 host");assert.ok(end>0);
let prefix=text.slice(0,end).replaceAll('package6-document-journey-current-owner-source.mjs','package6-document-journey-session-attachment-source.mjs')
 .replaceAll('buildDocumentJourneyCurrentOwnerSource','buildDocumentJourneySessionAttachmentSource')
 .replace('export {fixture,runDocumentJourneyDirectHandlers,loadDocumentHost};','export {fixture,runDocumentJourneyDirectHandlers,loadDocumentHost,link};')
 .replace('onOwnerReport=()=>{},failActorCommit=false,failConsumeAck=false,','sessionJournalFsync=()=>{},onOwnerReport=()=>{},failActorCommit=false,failConsumeAck=false,')
 .replace('fsyncSync(){},closeSync(){},fstatSync:stat','fsyncSync(){sessionJournalFsync(target.at(-1));},closeSync(){},fstatSync:stat');
prefix=prefix.replace("const original=new URL('./package6-document-journey-native-controller-composition.test.mjs',import.meta.url);",
 `const original=new URL('./package6-document-journey-native-controller-composition.test.mjs',${JSON.stringify(parent.href)});`)
 .replace(/^import ([^\n]+?) from '([^']+)'/gm,(all,bindings,p)=>p.startsWith('.')?`import ${bindings} from '${new URL(p,parent).href}'`:all);
const {api}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {api};').toString('base64')).catch(e=>{throw sanitize(e);});
const transportModule=await import(api.link('package6-document-session-transport-association-source.mjs'));
const invocation='12345678-1234-4567-89ab-123456789abc';
class Request extends EventEmitter{write(){return true;}end(){this.emit('finish');return this;}destroy(e){this.emit('error',e);this.emit('close');return this;}}
class Incoming extends EventEmitter{}
class Body{get body(){return this.stream;}}
class Response extends Body{}
async function fixture(options={}){
 const x=await api.fixture({sessionJournalFsync:line=>{if(options.failReceiptFsync&&JSON.parse(line).kind==='OBSERVED_OBJECT_SESSION_POST')throw Error('SYNTHETIC_FSYNC_FAILED');}}),storage=x.f.storage,originalBucket=storage.bucket.bind(storage),state={calls:0,sends:0,x};
 const client={async request(raw){
  state.calls++;assert.equal(raw,state.raw);assert.equal(JSON.parse(x.lines.at(-1)).kind,'PLANNED_OBJECT_SESSION_POST');
  const target=new URL(state.url),config={method:'POST',body:state.body,signal:state.guard.signal,redirect:'error',compress:false,size:1024,responseType:'unknown'};
  const response=await state.guard.fetch(target,config);Object.assign(response,{config:{...config,url:target},data:''});state.response=response;
  if(options.lostAck)throw Error('SYNTHETIC_ACK_LOST');
  return options.wrongResponse?Object.assign(new Response(),response):response;
 }};
 storage.authClient=client;storage.retryOptions={autoRetry:false,maxRetries:0};
 storage.bucket=name=>{const bucket=originalBucket(name);return {...bucket,file(p,opts){const rawFile=bucket.file(p,opts);return {...rawFile,async createResumableUpload(spec){
  const raw={method:'POST',url:`https://storage.googleapis.com/upload/storage/v1/b/${name}/o`,params:{name:p,uploadType:'resumable',ifGenerationMatch:0},
    data:{cacheControl:spec.metadata.cacheControl,contentDisposition:spec.metadata.contentDisposition,metadata:{...spec.metadata.metadata}},
    headers:{'X-Upload-Content-Type':spec.metadata.contentType,Origin:spec.origin,'User-Agent':'synthetic attachment',
      'x-goog-api-client':`gl-node/22.23.2 gccl/8.4.0-cjs gccl-invocation-id/${invocation}`,'x-goog-gcs-idempotency-token':invocation},validateStatus:()=>true};
  state.raw=raw;const target=new URL(raw.url);for(const [k,v]of new URLSearchParams(raw.params))target.searchParams.append(k,v);
  state.url=target.href;state.body=JSON.stringify(raw.data);
  const transport={request(){state.sends++;state.request=new Request();return state.request;}};state.transport=transport;state.original=transport.request;
  const fetch=async()=>{
    const request=transport.request(state.url,{method:'POST'});request.on('error',()=>{});
    request.write(Buffer.from(state.body));request.end();
    const [uri]=await rawFile.createResumableUpload(spec);state.uri=uri;
    const incoming=Object.assign(new Incoming(),{statusCode:200,rawHeaders:['Location',uri]});request.emit('response',incoming);
    incoming.emit('end');incoming.emit('close');request.emit('close');
    const response=Object.assign(new Response(),{stream:new PassThrough()});state.stream=response.stream;
    if(!options.pendingBody){const done=once(response.stream,'close');response.stream.end();response.stream.resume();await done;}
    return response;
  };
  state.guard=transportModule.createDocumentSessionTransportAssociation({transport,fetch,url:options.wrongTarget?state.url+'&wrong=1':state.url,
    body:options.wrongBody?'{}':state.body,requestPrototype:Request.prototype,incomingPrototype:Incoming.prototype,responsePrototype:Response.prototype,
    lifecycle:{bodyPrototype:Body.prototype,now:()=>0,schedule:()=>Object.freeze({}),cancel(){},deadlineMs:50,maxBodyBytes:1024}});
  const file={storage,bucket:{name,parent:storage},name:p,async createResumableUpload(){
    state.seen=await client.request(raw);state.returned=[options.wrongUri?'https://example.invalid/wrong':state.uri];return state.returned;
  }};
  state.attachInput={file,storage,authClient:client,authorizationId:spec.metadata.metadata.palUploadAuthorization,transport:state.guard};
  state.observer=x.controller.createSessionObserver(state.attachInput);
  const result=await state.observer.run(spec);assert.equal(result,state.returned);return result;
  }};
 }};};
 state.rows=()=>x.lines.map(line=>JSON.parse(line));return state;
}
function sanitize(error){if(error?.stack)error.stack=error.stack.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');return error;}
async function issue(s){try{return await s.x.issue();}catch(e){throw sanitize(e);}}
function close(s){try{s.x.controller.close();}catch(e){assert.ok(s.observer?.diagnostic().unsafe||s.x.controller.diagnostic().unsafe);}}

test('current47 factory shares plan, journal and transport brands without changing app or prior source',()=>{
 const b=build(),p=previous();assert.equal(b.manifest.hostFiles,47);assert.deepEqual(b.bundle,p.bundle);assert.equal(b.manifest.files.length,30);
 const changed=new Set([p.manifest.factoryEntry,'package6-document-journey-native-controller.mjs','package6-document-journey-native-owned.mjs']);
 for(const [name,source]of Object.entries(p.files))if(!changed.has(name))assert.equal(b.files[name],source,name);
 for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','processShutdownProven','requestBodyWireProven'])assert.equal(b.manifest[key],false);
 assert.throws(()=>transportModule.requireDocumentSessionTransportAssociation(Object.freeze({})),/DENIED/);
 const gaxios=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js','utf8');
 assert.equal(sha(gaxios),'dd3f86c42823271c5424faec676cfd1e29b0bf4d8f56c8dfc002abd6ac7ca89c');assert.ok(gaxios.includes('new URLSearchParams(opts.params)'));assert.ok(gaxios.includes('opts.body = JSON.stringify(opts.data);'));
});
test('current owner issuer connects one admitted POST through original response and File return to its existing journal',async()=>{
 const s=await fixture();try{
  const grant=await issue(s);assert.ok(grant.uploadUrl);assert.equal(s.calls,1);assert.equal(s.sends,1);assert.equal(s.seen,s.response);
  assert.equal(s.x.plan.bundleSha256,build().manifest.bundleSha256);assert.equal(s.x.built.manifest.files.length,47);
  const rows=s.rows().filter(r=>r.kind?.includes('OBJECT_SESSION_POST'));assert.equal(rows.length,2);assert.equal(rows[0].kind,'PLANNED_OBJECT_SESSION_POST');assert.equal(rows[1].kind,'OBSERVED_OBJECT_SESSION_POST');
  assert.equal(s.transport.request,s.original);const d=s.observer.diagnostic();assert.equal(d.modelCompleted,true);assert.equal(d.transport.closed,true);assert.equal(d.transport.sourceAdmissionCalls,1);
  assert.equal(d.transport.requestMethodsInstalled,false);assert.equal(d.transport.modelRequestBytesMatched,true);assert.equal(s.x.journal.diagnostic().pending,0);
  for(const k of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(d[k],false);
  assert.equal(JSON.stringify(d).includes(s.uri),false);assert.equal(s.x.f.counts().deleteAttempts,0);
 }finally{close(s);}
});
test('configured target or bytes differing from admitted issuer request stop before POST or session journal admission',async()=>{
 for(const option of ['wrongTarget','wrongBody']){const s=await fixture({[option]:true});try{await assert.rejects(issue(s));assert.equal(s.calls,0);assert.equal(s.sends,0);assert.equal(s.rows().filter(r=>r.kind?.includes('OBJECT_SESSION_POST')).length,0);}finally{close(s);}}
});
test('wrong response identity, wrong File URI or lost acknowledgement never produce a session receipt or automatic resend',async()=>{
 for(const option of ['wrongResponse','wrongUri','lostAck']){const s=await fixture({[option]:true});try{
  await assert.rejects(issue(s));assert.equal(s.calls,1);assert.equal(s.sends,1);assert.equal(s.rows().filter(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST').length,0);assert.equal(s.observer.diagnostic().unsafe,true);
 }finally{close(s);}}
});
test('pending response body withholds journal completion and keeps uncertain closure explicit',async()=>{
 const s=await fixture({pendingBody:true});try{await assert.rejects(issue(s));assert.equal(s.rows().filter(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST').length,0);
 assert.equal(s.observer.diagnostic().modelCompleted,false);assert.ok(s.observer.diagnostic().closureFailures.includes('TRANSPORT_CLOSURE'));assert.equal(s.calls,1);
 }finally{close(s);}
});
test('owner rejects second attachment after successful session without another POST',async()=>{
 const s=await fixture();try{await issue(s);assert.throws(()=>s.x.controller.createSessionObserver(s.attachInput),/DENIED/);assert.equal(s.sends,1);}finally{close(s);}
});
test('receipt fsync failure after closed transport withholds the session URL and preserves the failed journal',async()=>{
 const s=await fixture({failReceiptFsync:true});try{await assert.rejects(issue(s));const d=s.observer.diagnostic();
 assert.equal(d.transport.closed,true);assert.equal(d.modelCompleted,false);assert.equal(d.unsafe,true);assert.equal(s.x.journal.diagnostic().unsafe,true);
 assert.equal(s.calls,1);assert.equal(s.sends,1);assert.ok(s.rows().some(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST'),'failed fsync may leave written but unaccepted evidence');
 }finally{close(s);}
});
test('failed owner attachment cannot be retried with a replacement input or count as successful closure',async()=>{
 const s=await fixture();try{const input={file:{},storage:{},authClient:{},authorizationId:'unplanned',transport:Object.freeze({})};
 const before=s.x.history.flat().length;assert.throws(()=>s.x.controller.createSessionObserver(input),/DENIED/);
 assert.throws(()=>s.x.controller.createSessionObserver(input),/DENIED/);assert.equal(s.x.controller.diagnostic().canonical.unsafe,true);
 assert.equal(s.x.history.flat().length,before);assert.equal(s.calls,0);assert.equal(s.sends,0);
 }finally{close(s);}
});
