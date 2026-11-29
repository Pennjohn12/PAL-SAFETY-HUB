// INACTIVE source preparation. Invoke only with memory ports until a separately
// qualified host attests fetch, https.request, all instance prototypes and their
// source graph. Supplied functions/prototypes are NOT native provenance.
// Retained node-fetch: send(url, options) returns request_ BEFORE it registers
// request_.on('response'). Installing our owned listeners before returning that
// SAME request captures rawHeaders before fromRawHeaders/Headers normalization.
import {AsyncLocalStorage} from 'node:async_hooks';
import {EventEmitter} from 'node:events';
import {Readable, PassThrough} from 'node:stream';
import {types, isDeepStrictEqual} from 'node:util';
import {projectDocumentSessionRawResponse} from './package6-document-session-raw-response-source.mjs';

const on = EventEmitter.prototype.on, off = EventEmitter.prototype.removeListener;
const then = Promise.prototype.then;
const urlPrototype=URL.prototype, hrefDescriptor=Object.getOwnPropertyDescriptor(URL.prototype,'href');
const bodyEndedGetter=Object.getOwnPropertyDescriptor(Readable.prototype,'readableEnded').get;
const bodyClosedGetter=Object.getOwnPropertyDescriptor(Readable.prototype,'closed').get;
const bodyDestroy=Readable.prototype.destroy;
const controllerAbort=AbortController.prototype.abort;
const controllerSignal=Object.getOwnPropertyDescriptor(AbortController.prototype,'signal').get;
const flags = Object.freeze({nativeQualified:false, executionReady:false, ownershipCredit:false, cleanupReady:false});
const leases = new WeakSet(), failedTransports = new WeakSet();
const associations = new WeakSet();
const denied = () => Error('P6_DOCUMENT_SESSION_TRANSPORT_DENIED');
// Private module identity, not native provenance or execution authorization.
export function requireDocumentSessionTransportAssociation(value) {
  if (!value || types.isProxy(value) || !associations.has(value)) throw denied();
  return value;
}
function object(v) {if (!v || !['object','function'].includes(typeof v) || types.isProxy(v)) throw denied(); return v;}
function own(v,k) {object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function plain(v,maximum=32) {
  object(v);if(![Object.prototype,null].includes(Object.getPrototypeOf(v)))throw denied();
  const keys=Reflect.ownKeys(v);if(keys.length>maximum||keys.some(k=>typeof k!=='string'))throw denied();
  for(const k of keys)own(v,k);return v;
}
function method(v,k) {
  for(let p=object(v),n=0;p&&n<10;p=Object.getPrototypeOf(p),n++) {
    object(p);const d=Object.getOwnPropertyDescriptor(p,k);
    if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))throw denied();return d.value;}
  }
  throw denied();
}
function same(a,b) {return !!a&&!!b&&['value','get','set','enumerable','configurable','writable'].every(k=>a[k]===b[k]);}
function ordinaryPromise(p) {
  object(p);if(!types.isPromise(p)||Object.getPrototypeOf(p)!==Promise.prototype||Object.hasOwn(p,'constructor'))throw denied();return p;
}
function address(v) {
  if(typeof v==='string')return v;
  object(v);
  if(Object.getPrototypeOf(v)!==urlPrototype||Object.hasOwn(v,'href')
    ||!same(Object.getOwnPropertyDescriptor(urlPrototype,'href'),hrefDescriptor))throw denied();
  return Reflect.apply(hrefDescriptor.get,v,[]); // Captured built-in brand check; never user coercion.
}

export function createDocumentSessionTransportAssociation(input) {
  plain(input,8);
  const keys=['transport','fetch','url','body','requestPrototype','incomingPrototype','responsePrototype','lifecycle'];
  if(Reflect.ownKeys(input).length!==keys.length)throw denied();
  const {transport,fetch:originalFetch,url,body,requestPrototype,incomingPrototype,responsePrototype,lifecycle}=Object.fromEntries(keys.map(k=>[k,own(input,k)]));
  for(const v of [transport,requestPrototype,incomingPrototype,responsePrototype])object(v);
  if(typeof originalFetch!=='function'||types.isProxy(originalFetch)||typeof url!=='string'||url.length>8192
    ||!url.startsWith('https://storage.googleapis.com/upload/storage/v1/b/')||/[\s\\#]/.test(url)
    ||typeof body!=='string'||Buffer.byteLength(body)>16384)throw denied();
  plain(lifecycle,6);
  const lifecycleKeys=['bodyPrototype','now','schedule','cancel','deadlineMs','maxBodyBytes'];
  if(Reflect.ownKeys(lifecycle).length!==lifecycleKeys.length)throw denied();
  const {bodyPrototype,now,schedule,cancel,deadlineMs,maxBodyBytes}=Object.fromEntries(lifecycleKeys.map(k=>[k,own(lifecycle,k)]));
  object(bodyPrototype);
  for(const fn of [now,schedule,cancel])if(typeof fn!=='function'||types.isProxy(fn))throw denied();
  if(!Number.isInteger(deadlineMs)||deadlineMs<1||deadlineMs>30000
    ||!Number.isInteger(maxBodyBytes)||maxBodyBytes<1||maxBodyBytes>65536
    ||Object.getPrototypeOf(responsePrototype)!==bodyPrototype)throw denied();
  const bodyDescriptor=Object.getOwnPropertyDescriptor(bodyPrototype,'body');
  if(!bodyDescriptor||typeof bodyDescriptor.get!=='function'||bodyDescriptor.set||types.isProxy(bodyDescriptor.get))throw denied();
  // This injected getter and clock are NOT source-attested native capabilities.
  // A future host must attest the exact ESM Body getter before calling it.
  const controller=new AbortController(),signal=Reflect.apply(controllerSignal,controller,[]);
  // These are already-admitted request primitives, NOT authorization. Exact
  // bucket/path/query/body admission remains the existing issuer/session guard.
  const original=Object.getOwnPropertyDescriptor(transport,'request');
  if(!original||!Object.hasOwn(original,'value')||typeof original.value!=='function'
    ||types.isProxy(original.value)||!original.configurable||leases.has(transport)||failedTransports.has(transport))throw denied();
  const context=new AsyncLocalStorage(),invocation=Object.freeze({});
  const hooks=[],closureFailures=[];let installed=false,closed=false,unsafe=false,primary=null,active=false,pending=false;
  let fetchCalls=0,sendCalls=0,rawEvents=0,gaxiosCalls=0,fileCalls=0,sourceAdmissionCalls=0;
  let request=null,incoming=null,response=null,rawSnapshot=null,projection=null;
  const expectedRequestBytes=Buffer.from(body,'utf8');
  let requestBytes=0,requestWrites=0,requestEndCalls=0,requestFinished=false,requestFinishEvents=0,requestWriteBusy=false,requestMethodsInstalled=false;
  const requestMethods=[],requestBufferViews=[];
  let fetchAddress=null;
  let requestClosed=false,incomingEnded=false,incomingClosed=false,fetchSettled=false,associated=false;
  let destroyRequest=null,destroyCalled=false,restoreCollision=false;
  let responseBody=null,bodyEnded=false,bodyClosed=false,bodyDestroyed=false,bodyCaptured=false;
  let deadlineStarted=false,deadlineExpired=false,deadlineAt=null,lastNow=null,timerHandle=null,timerActive=false,abortCalled=false,closing=false;
  const guardDescriptor={value:sendGuard,writable:false,configurable:true,enumerable:original.enumerable};
  function poison(code){unsafe=true;primary??=code;associated=false;failedTransports.add(transport);}
  function fail(code){poison(code);throw denied();}
  function identity(){
    if(!same(Object.getOwnPropertyDescriptor(transport,'request'),guardDescriptor))fail('REQUEST_HOOK_DRIFT');
    if(requestMethodsInstalled){
      if(Object.getPrototypeOf(request)!==requestPrototype)fail('REQUEST_PROTOTYPE_DRIFT');
      for(const slot of requestMethods)if(slot.installed&&(!same(Object.getOwnPropertyDescriptor(request,slot.key),slot.installed)
        ||method(requestPrototype,slot.key)!==slot.original))fail('REQUEST_BODY_HOOK_DRIFT');
    }
  }
  function healthy(){checkDeadline();if(closed||unsafe||failedTransports.has(transport))fail('TERMINAL');identity();}
  function listen(receiver,event,fn){healthy();Reflect.apply(on,receiver,[event,fn]);hooks.push({receiver,event,fn});healthy();}
  function stopRequest(){
    if(request&&!destroyCalled&&destroyRequest){destroyCalled=true;try{Reflect.apply(destroyRequest,request,[denied()]);}catch{poison('OWNED_DESTROY_FAILED');}}
  }
  function stopBody(){
    // A bounded abort closes the stream without injecting an unhandled error
    // if listener admission failed. An active decoder observes premature close.
    if(responseBody&&!bodyDestroyed){bodyDestroyed=true;try{Reflect.apply(bodyDestroy,responseBody,[]);}catch{poison('OWNED_BODY_DESTROY_FAILED');}}
  }
  function abortOwned(){
    if(!abortCalled){abortCalled=true;try{Reflect.apply(controllerAbort,controller,[denied()]);}catch{poison('OWNED_ABORT_FAILED');}}
    stopRequest();stopBody();
  }
  function time(){
    const value=Reflect.apply(now,undefined,[]);
    if(typeof value!=='number'||!Number.isFinite(value)||value<0||(lastNow!==null&&value<lastNow))throw denied();
    lastNow=value;return value;
  }
  function checkDeadline(){
    if(!deadlineStarted||closed)return;
    try{if(time()>=deadlineAt){deadlineExpired=true;poison('DEADLINE_EXCEEDED');abortOwned();}}
    catch{poison('CLOCK_FAILED');abortOwned();}
  }
  function startDeadline(){
    deadlineAt=time()+deadlineMs;deadlineStarted=true;timerActive=true;
    try{
      timerHandle=Reflect.apply(schedule,undefined,[()=>{
        if(!timerActive||closed)return;
        // Early/multiple callback behavior is not trusted or rescheduled.
        try{if(time()<deadlineAt)poison('EARLY_DEADLINE_CALLBACK');else {deadlineExpired=true;poison('DEADLINE_EXCEEDED');}}
        catch{poison('CLOCK_FAILED');}
        abortOwned();
      },deadlineMs]);
      if(timerHandle===undefined||timerHandle===null)fail('DEADLINE_HANDLE');
      healthy();
    }catch(error){poison('DEADLINE_START');abortOwned();throw error;}
  }
  function cancelDeadline(){
    if(!timerActive)return;
    try{
      if(timerHandle===null||timerHandle===undefined||Reflect.apply(cancel,undefined,[timerHandle])!==undefined)throw denied();
      timerActive=false;checkDeadline();
    }catch{closureFailures.push('DEADLINE_CANCEL_FAILED');poison('DEADLINE_CANCEL_FAILED');throw denied();}
  }
  function captureBody(value){
    object(value);
    if(Object.getPrototypeOf(value)!==responsePrototype||Object.getPrototypeOf(responsePrototype)!==bodyPrototype
      ||Object.hasOwn(value,'body')||!same(Object.getOwnPropertyDescriptor(bodyPrototype,'body'),bodyDescriptor))fail('BODY_GETTER_IDENTITY');
    const candidate=Reflect.apply(bodyDescriptor.get,value,[]);object(candidate);
    // With compress:false retained node-fetch pumps into exactly a PassThrough.
    // No data listener, resume(), read() or replacement body: Gaxios consumes it.
    if(Object.getPrototypeOf(candidate)!==PassThrough.prototype||Object.hasOwn(candidate,'destroy'))fail('BODY_STREAM_IDENTITY');
    responseBody=candidate;bodyCaptured=true;
    const add=(event,fn)=>{Reflect.apply(on,candidate,[event,fn]);hooks.push({receiver:candidate,event,fn});};
    add('error',()=>{poison('RESPONSE_BODY_ERROR');abortOwned();});
    add('end',()=>{bodyEnded=true;});add('close',()=>{bodyClosed=true;});
    bodyEnded=Reflect.apply(bodyEndedGetter,candidate,[]);bodyClosed=Reflect.apply(bodyClosedGetter,candidate,[]);
    if(unsafe||failedTransports.has(transport))stopBody();
  }
  function captureRaw(value){
    object(value);if(Object.getPrototypeOf(value)!==incomingPrototype)throw denied();
    const status=own(value,'statusCode'),raw=own(value,'rawHeaders');
    // Codec checks proxy/descriptor/count/byte bounds before we copy strings.
    const projected=projectDocumentSessionRawResponse({status,rawHeaders:raw});
    const count=Object.getOwnPropertyDescriptor(raw,'length').value;
    return {projection:projected,snapshot:Object.freeze({status,rawHeaders:Object.freeze(Array.from({length:count},(_,i)=>own(raw,String(i))))})};
  }
  function responseEvent(value){
    // Never throw an uncaught exception from a native EventEmitter callback.
    try{
      healthy();if(!active||this!==request||++rawEvents!==1)fail('RESPONSE_EVENT_ASSOCIATION');
      object(value);if(Object.getPrototypeOf(value)!==incomingPrototype)fail('INCOMING_INSTANCE');
      incoming=value;
      listen(incoming,'end',()=>{incomingEnded=true;});
      listen(incoming,'close',()=>{incomingClosed=true;});
      listen(incoming,'error',()=>{poison('INCOMING_ERROR');stopRequest();});
      listen(incoming,'aborted',()=>{poison('INCOMING_ABORTED');stopRequest();});
      const captured=captureRaw(incoming);rawSnapshot=captured.snapshot;projection=captured.projection;
    }catch{poison('RAW_RESPONSE_CAPTURE');stopRequest();}
  }
  function installRequestBodyObservation(){
    // Retained node-fetch turns the JSON string into a Buffer and pipelines its
    // Readable into this SAME ClientRequest. Node end(chunk) calls private write_
    // directly, so both public write and end must be observed before forwarding.
    // This proves admitted request-method bytes in models, not remote receipt.
    for(const key of ['write','end']){
      if(Object.hasOwn(request,key)||!Object.isExtensible(request))fail('REQUEST_BODY_METHOD_SHADOW');
      requestMethods.push({key,original:method(requestPrototype,key),installed:null});
    }
    function observeBodyCall(receiver,key,args){
      healthy();if(receiver!==request||!active||context.getStore()!==invocation||requestWriteBusy)fail('REQUEST_BODY_CALL_SCOPE');
      requestWriteBusy=true;
      try{
        if(requestEndCalls||args.length>3)fail('REQUEST_BODY_CALL_ORDER');
        let chunk=args[0],encoding=args[1],callback=args[2];
        if(key==='end'&&typeof chunk==='function'){if(args.length!==1)fail('REQUEST_END_CALLBACK');callback=chunk;chunk=undefined;encoding=undefined;}
        else if(typeof encoding==='function'){if(args.length>2)fail('REQUEST_WRITE_CALLBACK');callback=encoding;encoding=undefined;}
        if(callback!==undefined&&(typeof callback!=='function'||types.isProxy(callback)))fail('REQUEST_BODY_CALLBACK');
        if(encoding!==undefined&&encoding!==null&&encoding!==''&&encoding!=='utf8'&&encoding!=='utf-8')fail('REQUEST_BODY_ENCODING');
        let bytes=null;
        if(typeof chunk==='string')bytes=Buffer.from(chunk,'utf8');
        else if(Buffer.isBuffer(chunk)&&!types.isProxy(chunk)&&Object.getPrototypeOf(chunk)===Buffer.prototype)bytes=Buffer.from(chunk);
        else if(key!=='end'||chunk!==undefined&&chunk!==null)fail('REQUEST_BODY_CHUNK');
        if(bytes){
          if(bytes.length===0||requestWrites>=16||requestBytes+bytes.length>expectedRequestBytes.length
            ||!bytes.equals(expectedRequestBytes.subarray(requestBytes,requestBytes+bytes.length)))fail('REQUEST_BODY_BYTES');
          requestWrites++;requestBytes+=bytes.length;
          if(Buffer.isBuffer(chunk))requestBufferViews.push({chunk,bytes});
        }
        if(key==='end'){
          if(requestBytes!==expectedRequestBytes.length)fail('REQUEST_BODY_INCOMPLETE');
          requestEndCalls++;
        }else if(!bytes)fail('REQUEST_WRITE_EMPTY');
        const slot=requestMethods.find(slot=>slot.key===key);
        const result=Reflect.apply(slot.original,receiver,args); // SAME arguments/callback/chunk, preserve backpressure.
        if(Buffer.isBuffer(chunk)&&!chunk.equals(bytes))fail('REQUEST_BODY_MUTATED');
        if(key==='write'?typeof result!=='boolean':result!==request)fail('REQUEST_BODY_RETURN');
        healthy();return result;
      }catch(error){poison('REQUEST_BODY_OBSERVATION');abortOwned();throw error;}
      finally{requestWriteBusy=false;}
    }
    for(const slot of requestMethods){
      const wrapper=function(...args){return observeBodyCall(this,slot.key,args);};
      const descriptor={value:wrapper,writable:false,enumerable:false,configurable:true};
      Object.defineProperty(request,slot.key,descriptor);slot.installed=descriptor;requestMethodsInstalled=true;
    }
    listen(request,'finish',()=>{
      // Native finish may arrive after fetch resolves. It still must belong to
      // the one observed end and exact admitted body, never an early fake end.
      try{
        if(++requestFinishEvents!==1||requestEndCalls!==1||requestBytes!==expectedRequestBytes.length)throw denied();
        requestBuffersCurrent();requestFinished=true;
      }catch{poison('REQUEST_FINISH_ASSOCIATION');abortOwned();}
    });
  }
  function requestBuffersCurrent(){
    for(const view of requestBufferViews)if(!view.chunk.equals(view.bytes))fail('REQUEST_BODY_LATE_MUTATION');
  }
  function requestBodyComplete(){
    requestBuffersCurrent();
    if(requestWriteBusy||requestEndCalls!==1||requestFinishEvents!==1||!requestFinished||requestBytes!==expectedRequestBytes.length)fail('REQUEST_BODY_UNCONFIRMED');
  }
  function sendGuard(...args){
    healthy();if(!active||context.getStore()!==invocation||sendCalls++!==0||args.length!==2)fail('SECOND_OR_FOREIGN_SEND');
    const [address,options]=args;plain(options);
    if(address!==url||own(options,'method')!=='POST')fail('SEND_TARGET');
    const result=Reflect.apply(original.value,this,args);
    object(result);if(Object.getPrototypeOf(result)!==requestPrototype)fail('REQUEST_INSTANCE');
    request=result;destroyRequest=method(request,'destroy');
    // Node-fetch obtains this exact request before registering its callbacks.
    listen(request,'error',()=>poison('REQUEST_ERROR'));
    listen(request,'close',()=>{requestClosed=true;});
    listen(request,'response',responseEvent);
    installRequestBodyObservation();
    healthy();
    return result;
  }
  function rawUnchanged(){
    const next=captureRaw(incoming);
    if(!isDeepStrictEqual(next.snapshot,rawSnapshot))fail('RAW_RESPONSE_CHANGED');
  }
  leases.add(transport);
  try{Object.defineProperty(transport,'request',guardDescriptor);installed=true;}
  catch{leases.delete(transport);throw denied();}
  const association=Object.freeze({
    admitSourceRequest(input){
      try{
        healthy();plain(input,2);
        if(sourceAdmissionCalls++!==0||fetchCalls||sendCalls||Reflect.ownKeys(input).length!==2
          ||own(input,'url')!==url||own(input,'body')!==body)fail('SOURCE_REQUEST_ASSOCIATION');
      }catch(error){poison('SOURCE_ADMISSION');abortOwned();throw error;}
    },
    signal,
    async fetch(target,options){
      let ownsCompletion=false;
      try{
        healthy();if(fetchCalls++!==0)fail('SECOND_FETCH');ownsCompletion=true;plain(options);
        if(address(target)!==url||own(options,'method')!=='POST'||own(options,'body')!==body||own(options,'redirect')!=='error'
          ||own(options,'signal')!==signal||own(options,'compress')!==false||own(options,'size')!==maxBodyBytes
          ||own(options,'responseType')!=='unknown')fail('FETCH_TARGET_OR_REDIRECT');
        fetchAddress=target;
        active=true;pending=true;
        startDeadline();
        const promise=context.run(invocation,()=>Reflect.apply(originalFetch,undefined,[target,options]));
        response=await Reflect.apply(then,ordinaryPromise(promise),[value=>value]);
        // Capture a late returned body too, so expiration never abandons it.
        captureBody(response);
        healthy();object(response);
        if(Object.getPrototypeOf(response)!==responsePrototype||sendCalls!==1||rawEvents!==1||!projection)fail('FETCH_RESPONSE_ASSOCIATION');
        rawUnchanged();return response; // Original Response, never a plain substitute.
      }catch(error){poison('FETCH_FAILED');abortOwned();throw error;}
      finally{if(ownsCompletion){pending=false;active=false;fetchSettled=true;}}
    },
    observeGaxiosResponse(value){
      try{
        healthy();requestBodyComplete();if(pending||!fetchSettled||gaxiosCalls++!==0||value!==response)fail('GAXIOS_RESPONSE_IDENTITY');
        rawUnchanged();const config=plain(own(value,'config'));
        // Retained Gaxios keeps config.url, passing the SAME URL to fetch.
        // Require identity plus unchanged bytes; never String(unknownObject).
        if(own(config,'method')!=='POST'||own(config,'body')!==body||own(config,'url')!==fetchAddress
          ||address(fetchAddress)!==url||own(config,'signal')!==signal||own(config,'compress')!==false
          ||own(config,'size')!==maxBodyBytes||own(config,'responseType')!=='unknown')fail('GAXIOS_REQUEST_ASSOCIATION');
        return projection;
      }catch(error){poison('GAXIOS_OBSERVATION');abortOwned();throw error;}
    },
    observeFileReturn(value){
      try{
        healthy();requestBodyComplete();object(value);
        if(gaxiosCalls!==1||fileCalls++!==0||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype
          ||own(value,'length')!==1||Reflect.ownKeys(value).length!==2||own(value,'0')!==projection.locationHeaders[0].value)fail('FILE_URI_ASSOCIATION');
        rawUnchanged();associated=true;return value; // Original File result array.
      }catch(error){poison('FILE_OBSERVATION');abortOwned();throw error;}
    },
    close(){
      if(closed)return;
      if(closing)fail('CLOSE_REENTRY');closing=true;
      try {
      checkDeadline();
      if(pending||(fetchCalls&&!fetchSettled)||(request&&!requestClosed)||(incoming&&(!incomingClosed||(!incomingEnded&&!unsafe)))
        ||(responseBody&&(!bodyClosed||!Reflect.apply(bodyClosedGetter,responseBody,[])||(!unsafe&&(!bodyEnded||!Reflect.apply(bodyEndedGetter,responseBody,[])))))) {
        closureFailures.push('PENDING_CLOSURE');poison('PENDING_CLOSURE');abortOwned();throw denied();
      }
      if(!associated||!bodyCaptured||failedTransports.has(transport))poison('INCOMPLETE_ASSOCIATION');
      try{identity();requestBuffersCurrent();}catch{poison('CLOSURE_IDENTITY_OR_BODY_DRIFT');}
      cancelDeadline();
      // Restore only our own hook. A failed lease is never reusable.
      if(!same(Object.getOwnPropertyDescriptor(transport,'request'),guardDescriptor)) {
        restoreCollision=true;closureFailures.push('RESTORE_COLLISION');poison('RESTORE_COLLISION');throw denied();
      }
      if(requestMethodsInstalled&&requestMethods.some(slot=>slot.installed&&!same(Object.getOwnPropertyDescriptor(request,slot.key),slot.installed))){
        restoreCollision=true;closureFailures.push('REQUEST_BODY_RESTORE_COLLISION');poison('REQUEST_BODY_RESTORE_COLLISION');throw denied();
      }
      try{for(const h of hooks)Reflect.apply(off,h.receiver,[h.event,h.fn]);}
      catch{closureFailures.push('LISTENER_REMOVAL');poison('LISTENER_REMOVAL');throw denied();}
      if(!same(Object.getOwnPropertyDescriptor(transport,'request'),guardDescriptor)) {
        restoreCollision=true;closureFailures.push('RESTORE_COLLISION');poison('RESTORE_COLLISION');throw denied();
      }
      if(requestMethodsInstalled){
        for(const slot of requestMethods){
          if(!slot.installed)continue;
          if(!same(Object.getOwnPropertyDescriptor(request,slot.key),slot.installed)||!Reflect.deleteProperty(request,slot.key)){
            closureFailures.push('REQUEST_BODY_RESTORE_FAILED');poison('REQUEST_BODY_RESTORE_FAILED');throw denied();
          }
        }
        requestMethodsInstalled=false;
      }
      Object.defineProperty(transport,'request',original);installed=false;closed=true;
      if(!unsafe)leases.delete(transport);else throw denied();
      } finally {closing=false;}
    },
    diagnostic:()=>Object.freeze({...flags,unsafe,primary,closed,installed,pending,fetchCalls,sendCalls,rawEvents,gaxiosCalls,fileCalls,sourceAdmissionCalls,
      requestClosed,incomingEnded,incomingClosed,fetchSettled,modelAssociationMatched:associated&&!unsafe&&!failedTransports.has(transport),
      destroyCalled,restoreCollision,ownedListeners:closed?0:hooks.length,closureFailures:Object.freeze([...closureFailures]),
      bodyCaptured,bodyEnded,bodyClosed,bodyDestroyed,deadlineStarted,deadlineExpired,timerActive,abortCalled,
      requestBytes,requestWrites,requestEndCalls,requestFinished,requestFinishEvents,requestMethodsInstalled,
      modelRequestBytesMatched:requestFinished&&requestBytes===expectedRequestBytes.length&&!unsafe,
      modelBodyClosureMatched:bodyCaptured&&bodyEnded&&bodyClosed&&!unsafe,
      nativeProvenanceProven:false,responseBodyClosureProven:false,requestBodyWireProven:false,
      missing:Object.freeze(['NATIVE_FETCH_TRANSPORT_AND_INSTANCE_PROVENANCE',
        'AUTH_REFRESH_AND_ALL_CACHED_OR_ALTERNATE_TRANSPORT_ENTRYPOINTS','NATIVE_REQUEST_BODY_BYTES',
        'NATIVE_CLOCK_ABORT_AND_BODY_LIFECYCLE_QUALIFICATION','CURRENT_ASSEMBLY_INTEGRATION'])})
  });
  associations.add(association);return association;
}
