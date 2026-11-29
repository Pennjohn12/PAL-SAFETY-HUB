// INACTIVE Storage Upload construction/observer assembly. Imports no SDK.
// modules/authClient/responsePrototype are explicitly injected capabilities.
// Supplied identities and passing memory tests are NOT native provenance.
// A separate approved, isolated host must attest CJS exports AND the ESM
// node-fetch Response/auth transport before this can be used for acceptance.
import {Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {isCurrentDocumentObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createDocumentFlowPutObserverPreparation} from './package6-document-flow-runtime-put-observer-source.mjs';
import {createDocumentFlowSessionContract,DOCUMENT_SESSION_SOURCE} from './package6-document-flow-runtime-session-contract.mjs';
export const DOCUMENT_STORAGE_UPLOAD_HOST_SOURCE_PINS=Object.freeze({
  'resumable-upload.js':'676a6e138307a0e150848f67d4e2102f3ef98c93991e5690a71dd9903d52e60d'
});
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
  responseProvenanceQualified:false,transportQualified:false,checksumVerificationProven:false});
const denied=()=>Error('P6_DOCUMENT_STORAGE_UPLOAD_HOST_DENIED');
const destroy=Writable.prototype.destroy,on=EventEmitter.prototype.on,off=EventEmitter.prototype.removeListener;
const closedGetter=Object.getOwnPropertyDescriptor(Writable.prototype,'closed').get;
const destroyedGetter=Object.getOwnPropertyDescriptor(Writable.prototype,'destroyed').get;
const then=Promise.prototype.then;
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const same=(a,b)=>!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]&&Object.hasOwn(a,k)===Object.hasOwn(b,k));
function snapshot(v){object(v);return {prototype:Object.getPrototypeOf(v),entries:Reflect.ownKeys(v).map(k=>[k,Object.getOwnPropertyDescriptor(v,k)])};}
function matches(v,s){const keys=Reflect.ownKeys(v);return Object.getPrototypeOf(v)===s.prototype&&keys.length===s.entries.length
  &&s.entries.every(([k,d],i)=>keys[i]===k&&same(Object.getOwnPropertyDescriptor(v,k),d));}
export function reviewDocumentStorageUploadHostSources(sources){
  if(Reflect.ownKeys(object(sources)).length!==1)throw denied();
  const bytes=own(sources,'resumable-upload.js');
  if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==DOCUMENT_STORAGE_UPLOAD_HOST_SOURCE_PINS['resumable-upload.js'])throw denied();
  return Object.freeze({...flags,sourceReviewed:true});
}

// Constructs once on explicit call, never on import. The future native caller
// must have approval BEFORE invoking with the real collected constructor.
export function prepareDocumentFlowStorageUploadHost(options){
  object(options);const keys=['modules','plan','journal','sessionEvidence','authClient','responsePrototype'];
  if(Reflect.ownKeys(options).length!==keys.length)throw denied();
  const {modules,plan,journal,sessionEvidence,authClient,responsePrototype}=Object.fromEntries(keys.map(k=>[k,own(options,k)]));
  if(!isCurrentDocumentObjectPlan(plan)||Reflect.ownKeys(object(modules)).length!==1)throw denied();
  const module=object(own(modules,'resumable-upload.js')),Upload=own(module,'Upload');
  if(typeof Upload!=='function'||types.isProxy(Upload)||Object.getPrototypeOf(Upload)!==Writable)throw denied();
  const proto=object(own(Upload,'prototype'));
  if(Object.getPrototypeOf(proto)!==Writable.prototype||own(proto,'constructor')!==Upload)throw denied();
  for(const key of ['_write','_final','continueUploading','startUploading','makeRequestStream','responseHandler',
    'waitForNextChunk','upstreamIterator','pullFromChunkBuffer','onResponse']){
    const value=own(proto,key);if(typeof value!=='function'||types.isProxy(value))throw denied();
  }
  // Built-in public stream semantics are required, not lookalike overrides.
  for(const key of ['write','end','destroy','_destroy'])if(Object.hasOwn(proto,key))throw denied();
  object(authClient);object(responsePrototype);
  // Validate the already-observed session before any Upload construction. This
  // does not issue a URI, read credentials, write a grant or claim the journal.
  const session=createDocumentFlowSessionContract({source:DOCUMENT_SESSION_SOURCE,owner:plan.owner,
    sourceBucket:plan.objects[0].bucket,authorizationId:plan.request.authorizationId});
  const requestToken=session.observeRequest(own(sessionEvidence,'request'));
  const responseToken=session.observeResponse(requestToken,own(sessionEvidence,'response'));
  session.observeReturnedUri(responseToken,own(sessionEvidence,'returnedUri'));session.close();
  const snapshots=new Map([modules,module,Upload,proto,Writable,Writable.prototype,EventEmitter.prototype].map(v=>[v,snapshot(v)]));
  let upload,observer,primary=null,closed=false,started=false,pending=false,settled=false,unsafe=false,errorSeen=false,listening=false;
  const errors=[];
  function poison(code){unsafe=true;primary??=code;}
  function invariant(){
    if(closed||unsafe)throw denied();
    for(const [value,saved]of snapshots)if(!matches(value,saved)){poison('EXPORT_OR_STREAM_DRIFT');throw denied();}
    if(upload&&Object.getPrototypeOf(upload)!==proto){poison('INSTANCE_DRIFT');throw denied();}
  }
  const onError=()=>{errorSeen=true;};
  function stop(error){
    // Do not invoke provider/foreign destruction after prototype drift.
    if(upload&&Object.getPrototypeOf(upload)===proto&&!Object.hasOwn(upload,'_destroy')
      &&!Object.hasOwn(proto,'_destroy')&&matches(Writable.prototype,snapshots.get(Writable.prototype))){
      try{Reflect.apply(destroy,upload,[error]);}catch{errors.push('LOCAL_DESTROY_FAILED');}
    }else errors.push('LOCAL_DESTROY_UNSAFE');
  }
  try{
    invariant();
    // Fresh mutable config: native constructor adds authConfig.scopes and may
    // set retryOptions.maxRetries. No ambient credential discovery, alternate
    // endpoint, URI creation, unknown-offset probe, chunking or automatic retry.
    const cfg={bucket:plan.objects[0].bucket,file:plan.objects[0].path,
      uri:own(sessionEvidence,'returnedUri'),offset:0,authClient,
      metadata:{contentLength:9,contentType:'application/pdf'},customRequestOptions:{},
      retryOptions:{autoRetry:false,maxRetries:0,retryableErrorFn:()=>false},
      isPartialUpload:false,autoDestroy:true,emitClose:true};
    if(typeof cfg.uri!=='string'||!cfg.uri)throw denied();
    upload=Reflect.construct(Upload,[cfg]);invariant();
    if(Object.getPrototypeOf(upload)!==proto||Reflect.apply(destroyedGetter,upload,[])!==false||Reflect.apply(closedGetter,upload,[])!==false)throw denied();
    Reflect.apply(on,upload,['error',onError]);listening=true;
    for(const key of ['_write','_final','write','end','destroy','_destroy','startUploading','makeRequestStream',
      'responseHandler','continueUploading','waitForNextChunk','upstreamIterator','pullFromChunkBuffer','onResponse'])if(Object.hasOwn(upload,key))throw denied();
    if(own(upload,'authClient')!==authClient||own(upload,'uri')!==cfg.uri||own(upload,'offset')!==0
      ||own(upload,'numBytesWritten')!==0||own(upload,'numRetries')!==0||own(upload,'upstreamEnded')!==false)throw denied();
    const buffers=own(upload,'writeBuffers');
    if(!Array.isArray(buffers)||types.isProxy(buffers)||Object.getPrototypeOf(buffers)!==Array.prototype||Reflect.ownKeys(buffers).length!==1||buffers.length!==0)throw denied();
    observer=createDocumentFlowPutObserverPreparation({plan,journal,sessionEvidence,upload,authClient,responsePrototype,
      containAsyncReader:true,containUpstreamWait:true});invariant();
  }catch(error){poison('HOST_PREPARATION');if(upload&&Object.getPrototypeOf(upload)===proto){
    if(!listening)try{Reflect.apply(on,upload,['error',onError]);listening=true;}catch{}
    if(listening)stop(error);
  }throw error;}
  return Object.freeze({
    run(){
      try{invariant();if(started){poison('REUSED_HOST');throw denied();}}
      catch(error){if(!started)settled=true;stop(error);throw error;}
      started=true;pending=true;
      let result;
      try{result=observer.runWriteAndEnd(Buffer.from(plan.expectedBytes.utf8));}
      catch(error){pending=false;settled=true;poison('WRITER_START');stop(error);throw error;}
      // Gate downstream continuation on postflight too. This host-level promise
      // intentionally mediates the writer promise; original failure is retained.
      const completion=Reflect.apply(then,result,[()=>{
        pending=false;settled=true;try{invariant();if(observer.diagnostic().unsafe)throw denied();}
        catch(error){poison('POST_RUN_DRIFT');stop(error);throw error;}
      },error=>{pending=false;settled=true;poison('UPLOAD_FAILURE');stop(error);throw error;}]);
      Reflect.apply(then,completion,[undefined,()=>{}]);return completion;
    },
    assertCurrent(){invariant();return true;},
    close(){
      if(closed)return;
      if(pending||!settled||!Reflect.apply(closedGetter,upload,[])){poison('CLOSE_PENDING');throw denied();}
      try{invariant();}catch{poison('POSTFLIGHT');}
      try{observer.close();}catch{poison('OBSERVER_CLOSURE');}
      if(!observer.diagnostic().closed)throw denied();
      Reflect.apply(off,upload,['error',onError]);closed=true;if(unsafe)throw denied();
    },
    diagnostic:()=>Object.freeze({...flags,closed,started,pending,settled,unsafe,primary,errorSeen,
      localStreamClosed:!!upload&&Reflect.apply(closedGetter,upload,[]),observer:observer?.diagnostic()??null,
      closure:Object.freeze([...errors]),missing:Object.freeze(['NATIVE_CJS_EXPORT_ALLOCATION_QUALIFICATION',
        'NATIVE_ESM_RESPONSE_AND_AUTH_TRANSPORT_ATTESTATION','EXACT_ISOLATED_BACKEND_AND_EXECUTION_APPROVAL',
        'REAL_JOURNAL_DURABILITY_AND_NATIVE_RESOURCE_SHUTDOWN'])})
  });
}

