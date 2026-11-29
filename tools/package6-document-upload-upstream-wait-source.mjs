// INACTIVE replacement for ONE owned Storage 8.4 Upload.waitForNextChunk.
// Retained code awaits data/end only; racing it would leak its private listeners.
// This replaces the waiter, not the iterator or transport, before startUploading.
import {EventEmitter} from 'node:events';
import {types} from 'node:util';
const on=EventEmitter.prototype.on,off=EventEmitter.prototype.removeListener,then=Promise.prototype.then;
const used=new WeakSet(),deny=()=>Error('P6_UPLOAD_UPSTREAM_WAIT_DENIED');
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
function object(v){if(!v||typeof v!=='object'||types.isProxy(v))throw deny();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
function same(a,b){return !!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]);}
function method(v,k){
  const chain=[];
  for(let p=v,depth=0;p&&depth<8;p=Object.getPrototypeOf(p),depth++){
    object(p);chain.push(p);const d=Object.getOwnPropertyDescriptor(p,k);
    if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))throw deny();return {descriptor:d,chain};}
  }
  throw deny();
}
function rejected(error){const p=Promise.reject(error);Reflect.apply(then,p,[undefined,()=>{}]);return p;}

export function createDocumentUploadUpstreamWait(options){
  object(options);if(![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==3)throw deny();
  const upload=own(options,'upload'),onFailure=own(options,'onFailure'),permit=own(options,'permit');
  object(upload);
  if(!(upload instanceof EventEmitter)||used.has(upload)||!Object.isExtensible(upload)
    ||[onFailure,permit].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw deny();
  const original=Object.getOwnPropertyDescriptor(upload,'waitForNextChunk'),source=method(upload,'waitForNextChunk');
  if(original&&!original.configurable)throw deny();
  let failed=false,primary,disposed=false,pending=null,calls=0,notificationsFailed=false,restorationConflict=false,uploadCloseObserved=false;
  function state(){
    const buffers=own(upload,'writeBuffers'),ended=own(upload,'upstreamEnded');object(buffers);
    if(!Array.isArray(buffers)||Object.getPrototypeOf(buffers)!==Array.prototype||typeof ended!=='boolean')throw deny();
    const length=own(buffers,'length');if(!Number.isSafeInteger(length)||length<0)throw deny();return {length,ended};
  }
  state();
  function assertHealthy(){
    if(failed||disposed||!intact())throw deny();
  }
  function intact(){
    if(!same(Object.getOwnPropertyDescriptor(upload,'waitForNextChunk'),guardDescriptor))return false;
    for(let i=1;i<source.chain.length;i++){
      if(Object.getPrototypeOf(source.chain[i-1])!==source.chain[i])return false;
      if(i===source.chain.length-1&&!same(Object.getOwnPropertyDescriptor(source.chain[i],'waitForNextChunk'),source.descriptor))return false;
    }
    return true;
  }
  function release(token,error,value){
    if(pending!==token)return;
    pending=null;
    Reflect.apply(off,upload,['wroteToChunkBuffer',token.data]);Reflect.apply(off,upload,['upstreamFinished',token.end]);
    if(error)token.reject(primary);else token.resolve(value);
  }
  function fail(error){
    if(!failed){failed=true;primary=error;if(pending)release(pending,true);
      try{onFailure(error);}catch{notificationsFailed=true;}}
  }
  const onError=error=>fail(error),onClose=()=>{
    uploadCloseObserved=true;if(pending)fail(deny());
  };
  const guard=function(...args){
    try{
      assertHealthy();if(uploadCloseObserved||this!==upload||args.length||pending||permit()!==true)throw deny();calls++;
      const initial=state();
      // Preserve source order: buffered data wins, including after upstream end.
      if(initial.length)return Promise.resolve(true);
      if(initial.ended)return Promise.resolve(false);
      let resolve,reject;const result=new Promise((a,b)=>{resolve=a;reject=b;});
      const token={resolve,reject,data:null,end:null};pending=token;
      token.data=()=>{
        if(pending!==token)return;
        try{assertHealthy();state();release(token,false,true);}catch(error){fail(error);}
      };
      token.end=()=>{
        if(pending!==token)return;
        try{assertHealthy();const current=state();if(!current.ended)throw deny();release(token,false,current.length>0);}catch(error){fail(error);}
      };
      // Only these new listeners are ever removed. The original SDK method is
      // never called, so its inaccessible pending promise/listeners do not exist.
      Reflect.apply(on,upload,['wroteToChunkBuffer',token.data]);Reflect.apply(on,upload,['upstreamFinished',token.end]);
      Reflect.apply(then,result,[undefined,()=>{}]);return result;
    }catch(error){fail(error);return rejected(primary);}
  };
  const guardDescriptor={value:guard,writable:false,enumerable:original?.enumerable??source.descriptor.enumerable,configurable:true};
  Object.defineProperty(upload,'waitForNextChunk',guardDescriptor);used.add(upload);
  Reflect.apply(on,upload,['error',onError]);Reflect.apply(on,upload,['close',onClose]);
  return Object.freeze({
    abort:fail,assertHealthy,
    close(){
      if(disposed)return;
      if(pending){fail(deny());throw deny();}
      if(!intact()){
        restorationConflict=true;fail(deny());throw deny();
      }
      if(original)Object.defineProperty(upload,'waitForNextChunk',original);else delete upload.waitForNextChunk;
      Reflect.apply(off,upload,['error',onError]);Reflect.apply(off,upload,['close',onClose]);disposed=true;
    },
    diagnostic:()=>Object.freeze({failed,pendingWaits:pending?1:0,calls,disposed,notificationsFailed,restorationConflict,
      ownedListeners:disposed?0:2+(pending?2:0),hooksRestored:disposed,uploadCloseObserved,uploadClosureProven:false,...flags})
  });
}
