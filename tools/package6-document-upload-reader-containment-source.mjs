// INACTIVE host source. Only injected built-in memory Readables are exercised.
// Storage 8.4 constructs a plain Readable with an async _read, which Node does
// not await. Install at authClient.request, before that request consumes body.
// This owns reader errors and a request abort signal, NOT the transport/socket.
import {Readable} from 'node:stream';
import {EventEmitter} from 'node:events';
import {types} from 'node:util';

const then=Promise.prototype.then, on=EventEmitter.prototype.on, off=EventEmitter.prototype.removeListener;
const destroy=Readable.prototype.destroy, originalDestroy=Readable.prototype._destroy;
const signalAborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
const signalReason=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'reason').get;
const addEvent=EventTarget.prototype.addEventListener, removeEvent=EventTarget.prototype.removeEventListener;
const abort=AbortController.prototype.abort;
const used=new WeakSet();
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
const deny=()=>Error('P6_UPLOAD_READER_CONTAINMENT_DENIED');
function object(value){if(!value||typeof value!=='object'||types.isProxy(value))throw deny();return value;}
function data(value,key){object(value);const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
function same(a,b){return !!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]);}
function nativePromise(value){return types.isPromise(value)&&Object.getPrototypeOf(value)===Promise.prototype&&!Object.hasOwn(value,'constructor');}
function getter(key){return Object.getOwnPropertyDescriptor(Readable.prototype,key).get;}
const isClosed=getter('closed'),isDestroyed=getter('destroyed'),hasEnded=getter('readableEnded');

export function createDocumentUploadReaderContainment(options){
  object(options);
  if(![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==3)throw deny();
  const body=data(options,'body'), signal=data(options,'signal'), onFailure=data(options,'onFailure');
  object(body);object(signal);
  if(Object.getPrototypeOf(body)!==Readable.prototype||used.has(body)||!Object.isExtensible(body)
    ||typeof onFailure!=='function'||types.isProxy(onFailure))throw deny();
  // Never call a foreign destroy implementation. Retained Storage creates a
  // plain Readable, with built-in destroy and an own async read callback.
  if(Object.hasOwn(body,'destroy')||Object.hasOwn(body,'_destroy')||body.destroy!==destroy||body._destroy!==originalDestroy
    ||Reflect.apply(isDestroyed,body,[])||Reflect.apply(isClosed,body,[])||Reflect.apply(hasEnded,body,[]))throw deny();
  const readDescriptor=Object.getOwnPropertyDescriptor(body,'_read');
  if(!readDescriptor||!Object.hasOwn(readDescriptor,'value')||!readDescriptor.configurable
    ||typeof readDescriptor.value!=='function'||types.isProxy(readDescriptor.value))throw deny();
  // Brand checks invoke the built-in getter, never a caller-supplied getter.
  Reflect.apply(signalAborted,signal,[]);
  const controller=new AbortController();
  let failed=false,primary,closed=false,ended=false,disposed=false,requestStarted=false,requestSettled=false;
  let requestValue,pendingReads=0,readCalls=0,abortRequested=false,destroyRequested=false,notificationFailed=false;
  let restorationConflict=false,settled=false,resolveResult,rejectResult;
  const result=new Promise((resolve,reject)=>{resolveResult=resolve;rejectResult=reject;});
  // The original rejection is also delivered by dispatch(). This branch only
  // prevents an unhandled rejection if failure precedes the dispatch call.
  Reflect.apply(then,result,[undefined,()=>{}]);
  function complete(){
    settled=requestStarted&&requestSettled&&closed&&pendingReads===0;
    if(!failed&&settled&&ended)resolveResult(requestValue);
  }
  function fail(error){
    if(!failed){
      failed=true;primary=error;
      try{onFailure(error);}catch{notificationFailed=true;}
      rejectResult(primary);
    }
    // Aborting is an attempt, not proof that fetch/socket work has stopped.
    if(!abortRequested){abortRequested=true;try{Reflect.apply(abort,controller,[primary]);}catch{notificationFailed=true;}}
    // The owned error listener exists BEFORE destroy; it also forwards an
    // externally emitted body error to this same primary-error/request path.
    if(!destroyRequested){destroyRequested=true;try{Reflect.apply(destroy,body,[primary]);}catch{notificationFailed=true;}}
    complete();
  }
  const onError=error=>fail(error);
  const onEnd=()=>{
    if(!Reflect.apply(hasEnded,body,[])){fail(deny());return;}
    ended=true;complete();
  };
  const onClose=()=>{
    if(!Reflect.apply(isClosed,body,[])||!Reflect.apply(isDestroyed,body,[])){fail(deny());return;}
    closed=true;if(!ended&&!failed)fail(deny());complete();
  };
  const onAbort=()=>fail(Reflect.apply(signalReason,signal,[]));
  const guard=function(...args){
    if(failed||disposed)return;
    if(!requestStarted||closed||this!==body||args.length!==1||pendingReads||!same(Object.getOwnPropertyDescriptor(body,'_read'),guardDescriptor)){
      fail(deny());return;
    }
    readCalls++;pendingReads++;
    let returned;
    try{returned=Reflect.apply(readDescriptor.value,body,args);}
    catch(error){pendingReads--;fail(error);return;}
    if(!nativePromise(returned)){pendingReads--;fail(deny());return;}
    // Return undefined to Readable. Every original async read is observed and
    // its rejection goes to request failure AND destroy, not a silent sink.
    const watcher=Reflect.apply(then,returned,[()=>{pendingReads--;complete();},error=>{pendingReads--;fail(error);}]);
    Reflect.apply(then,watcher,[undefined,error=>fail(error)]);
  };
  const guardDescriptor={...readDescriptor,value:guard,writable:false};
  Reflect.apply(on,body,['error',onError]);Reflect.apply(on,body,['end',onEnd]);Reflect.apply(on,body,['close',onClose]);
  Object.defineProperty(body,'_read',guardDescriptor);used.add(body);
  Reflect.apply(addEvent,signal,['abort',onAbort,{once:true}]);
  if(Reflect.apply(signalAborted,signal,[]))onAbort();
  return Object.freeze({
    signal:controller.signal,
    dispatch(invoke){
      if(requestStarted||disposed||typeof invoke!=='function'||types.isProxy(invoke)){
        const error=deny();fail(error);
        // Do not return an old already-fulfilled result for a second dispatch.
        const refused=Promise.reject(error);Reflect.apply(then,refused,[undefined,()=>{}]);return refused;
      }
      requestStarted=true;
      if(failed){requestSettled=true;complete();return result;}
      let original;
      try{original=invoke(controller.signal);}catch(error){requestSettled=true;fail(error);return result;}
      if(!nativePromise(original)){requestSettled=true;fail(deny());return result;}
      const watcher=Reflect.apply(then,original,[value=>{requestSettled=true;requestValue=value;complete();},
        error=>{requestSettled=true;fail(error);}]);
      Reflect.apply(then,watcher,[undefined,error=>fail(error)]);
      return result;
    },
    abort:fail,
    close(){
      if(disposed)return;
      // Keep guards/listeners while a reader or request is still outstanding.
      // Never fabricate closure by dropping their observation or racing a timer.
      if(!settled){fail(deny());throw deny();}
      if(!same(Object.getOwnPropertyDescriptor(body,'_read'),guardDescriptor)){
        restorationConflict=true;fail(deny());throw deny();
      }
      Object.defineProperty(body,'_read',readDescriptor);
      Reflect.apply(off,body,['error',onError]);Reflect.apply(off,body,['end',onEnd]);Reflect.apply(off,body,['close',onClose]);
      Reflect.apply(removeEvent,signal,['abort',onAbort]);disposed=true;
    },
    diagnostic:()=>Object.freeze({failed,readCalls,pendingReads,requestStarted,requestSettled,bodyEndObserved:ended,
      bodyCloseObserved:closed,abortRequested,destroyRequested,settled,disposed,notificationFailed,restorationConflict,
      hooksRestored:disposed,mediatedRequestPromise:true,transportClosureProven:false,streamClosureProven:false,
      missing:Object.freeze(['NATIVE_READER_AND_LISTENER_PROVENANCE','REQUEST_SETTLEMENT_IS_NOT_TRANSPORT_DRAIN',
        'UPSTREAM_ITERATOR_AND_UPLOAD_CLOSURE','NATIVE_ABORT_AND_ERROR_PROPAGATION']),...flags})
  });
}
