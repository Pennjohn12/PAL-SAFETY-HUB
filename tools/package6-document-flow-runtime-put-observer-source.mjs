// INACTIVE source preparation. Install only on injected memory instances until a
// separately approved host qualifies the actual instances, getters and transport.
// Storage 8.4: startUploading -> makeRequestStream -> authClient.request ->
// onResponse -> responseHandler. Gaxios 7.3.1 returns a node-fetch Response with
// own config/data, NOT a plain {status,data} record. The supplied prototype below
// is an explicit, still-unqualified capability; this module imports no SDK.
import {AsyncLocalStorage} from 'node:async_hooks';
import {createHash} from 'node:crypto';
import {types, isDeepStrictEqual} from 'node:util';
import {createDocumentFlowPutContract, DOCUMENT_PUT_SOURCE} from './package6-document-flow-runtime-put-contract.mjs';
import {isCurrentDocumentObjectPlan} from './package6-document-flow-runtime-object-plan.mjs';
import {createDocumentUploadReaderContainment} from './package6-document-upload-reader-containment-source.mjs';
import {createDocumentUploadUpstreamWait} from './package6-document-upload-upstream-wait-source.mjs';
import {createDocumentUploadWriterStart} from './package6-document-upload-writer-start-source.mjs';

export const DOCUMENT_PUT_OBSERVER_SOURCE = Object.freeze({
  ...DOCUMENT_PUT_SOURCE,
  gaxiosSha256: 'dd3f86c42823271c5424faec676cfd1e29b0bf4d8f56c8dfc002abd6ac7ca89c',
  nodeFetchResponseSha256: 'c80a8b52cf1cd498382b28eff8033910bd941a3ec90fb64eaa80359e366bc475'
});
const flags = Object.freeze({nativeQualified:false, executionReady:false, ownershipCredit:false, cleanupReady:false});
const missing = Object.freeze(['NATIVE_INSTANCE_METHOD_AND_RESPONSE_GETTER_PROVENANCE',
  'SUPPLIED_BYTES_ARE_NOT_WIRE_CONSUMPTION', 'TRANSPORT_RETRY_REDIRECT_AUTH_REFRESH_AND_ISOLATION',
  'REAL_JOURNAL_DURABILITY', 'STREAM_AND_TRANSPORT_CLOSURE',
  'NATIVE_ASYNC_READ_ERROR_CONTAINMENT',
  'FRESH_LOOKUPS_AFTER_RESTORATION_UNCONTAINED', 'INDEPENDENT_VERSION_OWNERSHIP_AND_CLEANUP']);
const reserved = new WeakSet(), failed = new WeakSet();
const nativeThen = Promise.prototype.then;
const hrefGetter = Object.getOwnPropertyDescriptor(URL.prototype, 'href').get;
const denied = () => Error('P6_DOCUMENT_PUT_OBSERVER_DENIED');
const hash = v => createHash('sha256').update(v).digest('hex');
function object(v) { if (!v || !['object','function'].includes(typeof v) || types.isProxy(v)) throw denied(); return v; }
function own(v,k) { object(v); const d=Object.getOwnPropertyDescriptor(v,k); if(!d || !Object.hasOwn(d,'value'))throw denied(); return d.value; }
function exact(v,keys) { object(v); if(![Object.prototype,null].includes(Object.getPrototypeOf(v)) || Reflect.ownKeys(v).length!==keys.length)throw denied();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)])); }
function copy(v,depth=0,budget={nodes:0,characters:0}) {
  if(++budget.nodes>256)throw denied();
  if(v===null || typeof v==='boolean')return v;
  if(typeof v==='string' && v.length<=8192) {budget.characters+=v.length;if(budget.characters>16384)throw denied();return v;}
  if(typeof v==='number' && Number.isFinite(v))return v;
  object(v); if(depth>4 || ![Object.prototype,null].includes(Object.getPrototypeOf(v)))throw denied();
  const keys=Reflect.ownKeys(v); if(keys.length>32 || keys.some(k=>typeof k!=='string' || ['__proto__','constructor','prototype'].includes(k)))throw denied();
  return Object.freeze(Object.fromEntries(keys.map(k=>[k,copy(own(v,k),depth+1,budget)])));
}
function promise(p) { object(p); if(!types.isPromise(p) || Object.getPrototypeOf(p)!==Promise.prototype || Object.hasOwn(p,'constructor'))throw denied(); return p; }
function method(receiver,key) {
  const chain=[];
  for(let p=object(receiver); p && chain.length<8; p=Object.getPrototypeOf(p)) {
    object(p); chain.push(p); const d=Object.getOwnPropertyDescriptor(p,key);
    if(d) { if(!Object.hasOwn(d,'value') || typeof d.value!=='function' || types.isProxy(d.value))throw denied();
      return {receiver,key,chain,descriptor:d,fn:d.value,original:Object.getOwnPropertyDescriptor(receiver,key)}; }
  }
  throw denied();
}
function sameDescriptor(a,b) { return !!a && !!b && ['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]); }
function bytes(v) {
  object(v); if(!Buffer.isBuffer(v) || Object.getPrototypeOf(v)!==Buffer.prototype)throw denied();
  const keys=Reflect.ownKeys(v); if(keys.length>9 || keys.some((k,i)=>k!==String(i)))throw denied();
  return Buffer.from(keys.map(k=>{const n=own(v,k);if(!Number.isInteger(n)||n<0||n>255)throw denied();return n;}));
}

export function createDocumentFlowPutObserverPreparation(options) {
  const {plan,journal,sessionEvidence,upload,authClient,responsePrototype,containAsyncReader=false,containUpstreamWait=false}=exact(options,
    ['plan','journal','sessionEvidence','upload','authClient','responsePrototype',
      ...['containAsyncReader','containUpstreamWait'].filter(k=>Object.hasOwn(options,k))]);
  if(typeof containAsyncReader!=='boolean'||typeof containUpstreamWait!=='boolean'||(containUpstreamWait&&!containAsyncReader))throw denied();
  if(!isCurrentDocumentObjectPlan(plan))throw denied();
  for(const client of [upload,authClient])if(reserved.has(object(client))||failed.has(client))throw denied();
  object(responsePrototype);
  const responseGetters=Object.fromEntries(['status','url','redirected'].map(k=>{
    const d=Object.getOwnPropertyDescriptor(responsePrototype,k);
    if(!d || typeof d.get!=='function' || d.set || types.isProxy(d.get))throw denied(); return [k,d];
  }));
  const hooks=[method(upload,'startUploading'),method(upload,'makeRequestStream'),method(authClient,'request'),method(upload,'responseHandler')];
  for(const h of hooks)if(!Object.isExtensible(h.receiver) || (h.original && !h.original.configurable))throw denied();
  const context=new AsyncLocalStorage(), invocation=Object.freeze({});
  let phase='READY', unsafe=false, closed=false, active=false, primary=null, requestToken=null, receipt=null;
  let request=null, body=null, rawResponse=null, rawSnapshot=null, supplied=Buffer.alloc(0), endObserved=false;
  let requestCalls=0, authCalls=0, handlerCalls=0, startCalls=0, observedPromises=0, installed=false;
  let contract=null,reader=null,upstream=null,writer=null;
  function poison(code) {
    unsafe=true; primary??=code; for(const client of [upload,authClient])failed.add(client);
    try{contract?.fail();}catch{}
  }
  function cancel(error){upstream?.abort(error);reader?.abort(error);writer?.abort(error);}
  function fail(code) { const error=denied();poison(code);cancel(error);throw error; }
  function checkHooks() {
    for(const h of hooks) {
      if(!sameDescriptor(Object.getOwnPropertyDescriptor(h.receiver,h.key),h.guardDescriptor))fail('OWNED_HOOK_DRIFT');
      for(let i=0;i<h.chain.length;i++) {
        if(i && Object.getPrototypeOf(h.chain[i-1])!==h.chain[i])fail('METHOD_CHAIN_DRIFT');
        if(i && i===h.chain.length-1 && !sameDescriptor(Object.getOwnPropertyDescriptor(h.chain[i],h.key),h.descriptor))fail('METHOD_DRIFT');
      }
    }
  }
  function health() {
    if(unsafe||closed||failed.has(upload)||failed.has(authClient))fail('TERMINAL');
    checkHooks();
    if(upstream)try{upstream.assertHealthy();}catch{fail('UPSTREAM_HOOK_DRIFT');}
  }
  function scope(receiver,expected) { health(); if(!active || context.getStore()!==invocation || receiver!==expected)fail('OUTSIDE_INVOCATION'); }
  function config(initial=false) {
    if(own(upload,'authClient')!==authClient || own(upload,'uri')!==own(sessionEvidence,'returnedUri')
      || own(upload,'bucket')!==plan.objects[0].bucket || own(upload,'file')!==plan.objects[0].path
      || own(upload,'contentLength')!==9 || own(upload,'offset')!==0 || own(upload,'isPartialUpload')!==false
      || own(upload,'chunkSize')!==undefined || own(upload,'userProject')!==undefined)fail('UPLOAD_SCOPE');
    exact(own(upload,'customRequestOptions'),[]);
    const retry=own(upload,'retryOptions'); if(own(retry,'autoRetry')!==false || own(retry,'maxRetries')!==0)fail('RETRY_SCOPE');
    if(initial && (own(upload,'numBytesWritten')!==0 || own(upload,'numRetries')!==0))fail('UPLOAD_ALREADY_USED');
  }
  function observe(p,yes,no) {
    promise(p); observedPromises++;
    // Attach before returning the ORIGINAL Promise. Native awaits retain their
    // original result/error; abandoned observation rejections are contained.
    const watcher=Reflect.apply(nativeThen,p,[v=>{observedPromises--;try{yes(v);}catch{poison('OBSERVATION_FAILED');}},
      e=>{observedPromises--;poison('NATIVE_REJECTION');if(no)no(e);}]);
    Reflect.apply(nativeThen,watcher,[undefined,()=>poison('OBSERVER_REJECTION')]); return p;
  }
  function responseSnapshot(raw) {
    object(raw); if(Object.getPrototypeOf(raw)!==responsePrototype)fail('RESPONSE_CLASS');
    const values={};
    for(const [k,d]of Object.entries(responseGetters)) {
      if(Object.hasOwn(raw,k)||!sameDescriptor(Object.getOwnPropertyDescriptor(responsePrototype,k),d))fail('RESPONSE_GETTER_DRIFT');
      values[k]=Reflect.apply(d.get,raw,[]);
    }
    if(values.status!==200 || values.url!==request.url || values.redirected!==false)fail('TERMINAL_RESPONSE');
    const c=own(raw,'config'), url=own(c,'url');
    const address=typeof url==='string'?url:(object(url),Object.getPrototypeOf(url)===URL.prototype?Reflect.apply(hrefGetter,url,[]):fail('RESPONSE_URL'));
    if(own(c,'method')!=='PUT'||address!==request.url||own(c,'body')!==body)fail('RESPONSE_REQUEST_ASSOCIATION');
    const data=copy(own(raw,'data')); if(Object.hasOwn(data,'error'))fail('ERROR_BODY');
    const metadata=own(data,'metadata');
    const projected=Object.fromEntries(['bucket','name','generation','metageneration','size','contentType','cacheControl','contentDisposition'].map(k=>[k,own(data,k)]));
    projected.metadata=metadata;
    return Object.freeze({data,projection:Object.freeze({status:values.status,requestUri:request.url,object:Object.freeze(projected)})});
  }
  function install(h,fn) {
    h.guardDescriptor={value:fn,writable:false,enumerable:h.original?.enumerable??false,configurable:true};
    Object.defineProperty(h.receiver,h.key,h.guardDescriptor);
  }
  const startGuard=function(...args) {
    scope(this,upload); if(args.length||startCalls++)fail('START_REENTRY'); config(true); phase='STARTED';
    const original=observe(Reflect.apply(hooks[0].fn,this,args),()=>{
      active=false;
      if(unsafe)return;
      health(); if(!receipt || handlerCalls!==1 || authCalls!==1 || requestCalls!==1)fail('INCOMPLETE_NATIVE_RETURN');
      phase='MODEL_BOUND'; active=false;
    },()=>{active=false;});
    writer?.observeStart(original);return original;
  };
  const makeGuard=function(...args) {
    scope(this,upload); if(args.length!==1||requestCalls++)fail('REQUEST_REENTRY'); config();
    const r=exact(args[0],['method','url','headers','body']);
    if(r.method!=='PUT'||r.url!==own(sessionEvidence,'returnedUri')||own(r.headers,'Content-Range')!=='bytes 0-*/9')fail('REQUEST_SCOPE');
    const headerCopy=copy(r.headers); request={url:r.url,headers:headerCopy}; body=object(r.body);
    const push=method(body,'push'); if(push.original || !Object.isExtensible(body))fail('STREAM_PUSH_SCOPE');
    // This records bytes supplied to Readable.push, not socket consumption or a
    // checksum asserted by the server. No extra reader, buffering transport,
    // cancellation, retries or upstream reads are introduced.
    hooks.push(push);
    install(push,function(...pushArgs) {
      scope(this,body); if(pushArgs.length!==1 || endObserved)fail('STREAM_PUSH_ORDER');
      const chunk=pushArgs[0];
      if(chunk===null) {endObserved=true;if(supplied.length!==9)fail('SHORT_STREAM');}
      else {const b=bytes(chunk);if(!b.length||supplied.length+b.length>9)fail('STREAM_LENGTH');
        const next=Buffer.concat([supplied,b]);if(!next.equals(Buffer.from(plan.expectedBytes.utf8).subarray(0,next.length)))fail('STREAM_BYTES');supplied=next;}
      return Reflect.apply(push.fn,this,pushArgs);
    });
    // The contract admits the fixed nine-byte INTENT before dispatch. It is
    // settled only after observing that exact sequence supplied to this body.
    requestToken=contract.observeRequest({method:'PUT',uri:r.url,bucket:plan.objects[0].bucket,path:plan.objects[0].path,
      contentType:plan.expectedBytes.contentType,bytes:Buffer.from(plan.expectedBytes.utf8)});
    health(); if(own(args[0],'body')!==body||own(args[0],'url')!==request.url||!isDeepStrictEqual(copy(own(args[0],'headers')),headerCopy))fail('REQUEST_CHANGED');
    phase='REQUEST_ADMITTED';
    return observe(Reflect.apply(hooks[1].fn,this,args),v=>{health();if(v!==rawResponse||!rawSnapshot)fail('STREAM_RESPONSE_MISMATCH');});
  };
  const authGuard=function(...args) {
    scope(this,authClient); if(args.length!==1||authCalls++||phase!=='REQUEST_ADMITTED')fail('AUTH_REENTRY');
    const q=object(args[0]); if(own(q,'method')!=='PUT'||own(q,'url')!==request.url||own(q,'body')!==body
      ||!isDeepStrictEqual(copy(own(q,'headers')),request.headers))fail('AUTH_REQUEST_MISMATCH');
    let dispatched;
    if(containAsyncReader){
      // makeRequestStream has now installed its native upload AbortController.
      // Connect body failures to an additional owned request signal here, BEFORE
      // auth/fetch can read. Never replace body, bytes, URL or original headers.
      const descriptors=Object.getOwnPropertyDescriptors(q);
      if(Reflect.ownKeys(descriptors).some(k=>!Object.hasOwn(descriptors[k],'value')))fail('REQUEST_ACCESSOR');
      reader=createDocumentUploadReaderContainment({body,signal:own(q,'signal'),onFailure:error=>{
        poison('ASYNC_READER_OR_REQUEST_FAILURE');upstream?.abort(error);writer?.abort(error);
      }});
      const contained=Object.create(Object.getPrototypeOf(q),{...descriptors,
        signal:{...descriptors.signal,value:reader.signal}});
      dispatched=reader.dispatch(()=>Reflect.apply(hooks[2].fn,this,[contained]));
    }else dispatched=Reflect.apply(hooks[2].fn,this,args);
    return observe(dispatched,raw=>{
      health(); config();
      if(!endObserved||supplied.length!==9||hash(supplied)!==plan.expectedBytes.sha256
        ||own(upload,'numBytesWritten')!==9||own(upload,'numRetries')!==0)fail('UNPROVEN_SUPPLIED_BYTES');
      rawResponse=raw; rawSnapshot=responseSnapshot(raw); phase='RAW_RESPONSE_CAPTURED';
    });
  };
  const handlerGuard=function(...args) {
    scope(this,upload); if(args.length!==1||handlerCalls++||phase!=='RAW_RESPONSE_CAPTURED'||args[0]!==rawResponse)fail('HANDLER_ASSOCIATION');
    if(!isDeepStrictEqual(responseSnapshot(args[0]),rawSnapshot))fail('RAW_RESPONSE_CHANGED');
    receipt=contract.observeResponse(requestToken,rawSnapshot.projection); phase='RESPONSE_RECORDED';
    return observe(Reflect.apply(hooks[3].fn,this,args),()=>health());
  };
  try {
    config(true);
    contract=createDocumentFlowPutContract({plan,journal,sessionEvidence});
    for(const c of [upload,authClient])reserved.add(c);
    [startGuard,makeGuard,authGuard,handlerGuard].forEach((fn,i)=>install(hooks[i],fn)); installed=true;
    // Install BEFORE startUploading, and retain through responseHandler. In the
    // admitted offset=0, bytesWritten=0, no-chunk flow there is no fast-forward
    // or pre-buffer branch, but iterator AND post-response waits use this slot.
    if(containUpstreamWait)upstream=createDocumentUploadUpstreamWait({upload,
      onFailure:error=>{poison('UPSTREAM_WAIT_FAILURE');reader?.abort(error);writer?.abort(error);},
      permit:()=>{scope(upload,upload);return true;}});
  } catch(e) {
    poison('PREPARATION_FAILED');
    for(const h of hooks)if(h.guardDescriptor&&sameDescriptor(Object.getOwnPropertyDescriptor(h.receiver,h.key),h.guardDescriptor)) {
      if(h.original)Object.defineProperty(h.receiver,h.key,h.original);else delete h.receiver[h.key];
    }
    throw e;
  }
  return Object.freeze({
    runWriteAndEnd(value){
      health();if(active||phase!=='READY'||writer||!containAsyncReader||!containUpstreamWait)fail('WRITER_ENTRY_SCOPE');
      writer=createDocumentUploadWriterStart({upload,
        onFailure:error=>{poison('PUBLIC_WRITER_FAILURE');cancel(error);},
        enter:fn=>{health();active=true;return context.run(invocation,fn);}});
      return writer.run(value);
    },
    runStartUploading() {
      health();if(active||phase!=='READY'||writer)fail('RUN_REENTRY');active=true;
      // Caller must already have offset=0. In particular, this does NOT invoke
      // continueUploading to silently add its unknown-offset status PUT.
      try{return context.run(invocation,()=>Reflect.apply(startGuard,upload,[]));}catch(e){active=false;poison('START_FAILED');cancel(e);throw e;}
    },
    close() {
      if(closed)return;
      if(writer&&!writer.diagnostic().settled){poison('PUBLIC_WRITER_STILL_PENDING');cancel(denied());throw denied();}
      if(upstream&&(active||observedPromises||upstream.diagnostic().pendingWaits)){
        poison('UPSTREAM_LIFECYCLE_STILL_PENDING');cancel(denied());throw denied();
      }
      if(reader&&!reader.diagnostic().settled){
        poison('READER_OR_REQUEST_STILL_PENDING');cancel(denied());throw denied();
      }
      if(reader)try{reader.close();}catch{poison('READER_RESTORATION_CONFLICT');throw denied();}
      if(upstream)try{upstream.close();}catch{poison('UPSTREAM_RESTORATION_CONFLICT');throw denied();}
      if(writer)try{writer.close();}catch{poison('WRITER_RESTORATION_CONFLICT');throw denied();}
      if(active||observedPromises||phase!=='MODEL_BOUND')poison('INCOMPLETE_CLOSE');
      let conflict=false;
      for(const h of hooks) {
        if(!sameDescriptor(Object.getOwnPropertyDescriptor(h.receiver,h.key),h.guardDescriptor)){conflict=true;continue;}
        if(h.original)Object.defineProperty(h.receiver,h.key,h.original);else delete h.receiver[h.key];
      }
      if(conflict)poison('RESTORATION_CONFLICT');else installed=false;
      closed=true;context.disable();
      try{contract.close();}catch{poison('CONTRACT_CLOSE');}
      if(!unsafe)for(const c of [upload,authClient])reserved.delete(c);
      if(unsafe)throw denied();
    },
    diagnostic:()=>Object.freeze({phase,unsafe,closed,active,primary,requestCalls,authCalls,handlerCalls,
      suppliedBytes:supplied.length,streamEndObserved:endObserved,pendingPromises:observedPromises,
      hooksRestored:!installed,modelAssociationMatched:phase==='MODEL_BOUND'&&!unsafe,
      rawResponseCaptured:!!rawSnapshot,receipt,readerContainment:reader?.diagnostic()??null,upstreamWait:upstream?.diagnostic()??null,
      publicWriter:writer?.diagnostic()??null,
      wireConsumptionProven:false,streamClosureProven:false,missing,...flags})
  });
}
