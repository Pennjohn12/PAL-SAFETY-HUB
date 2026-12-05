// INACTIVE producer assembly: use public Writable.write/end. Never seed native
// buffers or remove Upload's constructor-owned once('writing') starter.
import {Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
import {types} from 'node:util';
const write=Writable.prototype.write,end=Writable.prototype.end,destroy=Writable.prototype.destroy,innerDestroy=Writable.prototype._destroy;
const on=EventEmitter.prototype.on,off=EventEmitter.prototype.removeListener,then=Promise.prototype.then;
const used=new WeakSet(),deny=()=>Error('P6_UPLOAD_WRITER_START_DENIED');
const getter=key=>Object.getOwnPropertyDescriptor(Writable.prototype,key).get;
const isClosed=getter('closed'),isDestroyed=getter('destroyed'),isFinished=getter('writableFinished'),isEnded=getter('writableEnded');
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
function object(value){if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))throw deny();return value;}
function own(value,key){object(value);const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
function same(a,b){return !!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]);}
function method(receiver,key){for(let p=receiver,n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){
  object(p);const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw deny();return d.value;}}
  throw deny();}
function bytes(value){object(value);if(!Buffer.isBuffer(value)||Object.getPrototypeOf(value)!==Buffer.prototype||Reflect.ownKeys(value).length!==9)throw deny();
  const copy=Buffer.alloc(9);for(let i=0;i<9;i++){const v=own(value,String(i));if(!Number.isInteger(v)||v<0||v>255)throw deny();copy[i]=v;}return copy;}
function rejected(error){const p=Promise.reject(error);Reflect.apply(then,p,[undefined,()=>{}]);return p;}

export function createDocumentUploadWriterStart(options){
  object(options);if(Reflect.ownKeys(options).length!==3)throw deny();
  const upload=own(options,'upload'),onFailure=own(options,'onFailure'),enter=own(options,'enter');object(upload);
  if(!(upload instanceof Writable)||used.has(upload)||!Object.isExtensible(upload)
    ||[onFailure,enter].some(fn=>typeof fn!=='function'||types.isProxy(fn))
    ||method(upload,'write')!==write||method(upload,'end')!==end||method(upload,'destroy')!==destroy||method(upload,'_destroy')!==innerDestroy
    ||Reflect.apply(isClosed,upload,[])||Reflect.apply(isDestroyed,upload,[])||Reflect.apply(isEnded,upload,[]))throw deny();
  const slots=['write','end'].map(key=>({key,original:Object.getOwnPropertyDescriptor(upload,key)}));
  if(slots.some(s=>s.original&&!s.original.configurable))throw deny();
  let failed=false,primary,started=false,startSettled=false,finished=false,closed=false,disposed=false,running=false;
  let writeCalls=0,endCalls=0,writeCallbacks=0,endCallbacks=0,starts=0,writeReturn=null,armed=null,input;
  let notificationFailed=false,restorationConflict=false,resolveResult,rejectResult;
  const result=new Promise((resolve,reject)=>{resolveResult=resolve;rejectResult=reject;});Reflect.apply(then,result,[undefined,()=>{}]);
  function complete(){if(!failed&&started&&startSettled&&finished&&closed&&writeCallbacks===1&&endCallbacks===1)resolveResult();}
  function fail(error){
    if(!failed){failed=true;primary=error;rejectResult(error);try{onFailure(error);}catch{notificationFailed=true;}}
    // Own error listener is already present. This is an attempted local stream
    // shutdown; closed/finished and actual request settlement remain separate.
    try{if(method(upload,'_destroy')!==innerDestroy)throw deny();Reflect.apply(destroy,upload,[primary]);}catch{notificationFailed=true;}
  }
  const onError=error=>fail(error),onFinish=()=>{
    if(!Reflect.apply(isFinished,upload,[])){fail(deny());return;}finished=true;complete();
  },onClose=()=>{
    if(!Reflect.apply(isClosed,upload,[])||!Reflect.apply(isDestroyed,upload,[])){fail(deny());return;}
    closed=true;if(!finished&&!failed)fail(deny());complete();
  };
  const writeCallback=error=>{if(writeCallbacks++){fail(deny());return;}if(error)fail(error);complete();};
  const endCallback=error=>{if(endCallbacks++){fail(deny());return;}if(error)fail(error);complete();};
  const guards=[function(...args){
    if(failed||disposed||this!==upload||armed!=='write'||writeCalls++||args.length!==2||args[0]!==input||args[1]!==writeCallback){const e=deny();fail(e);throw e;}
    armed=null;writeReturn=Reflect.apply(write,upload,args);return writeReturn;
  },function(...args){
    if(failed||disposed||this!==upload||armed!=='end'||endCalls++||args.length!==1||args[0]!==endCallback){const e=deny();fail(e);throw e;}
    armed=null;return Reflect.apply(end,upload,args);
  }];
  Reflect.apply(on,upload,['error',onError]);Reflect.apply(on,upload,['finish',onFinish]);Reflect.apply(on,upload,['close',onClose]);
  for(let i=0;i<slots.length;i++){const s=slots[i];s.guard={value:guards[i],writable:false,enumerable:s.original?.enumerable??false,configurable:true};Object.defineProperty(upload,s.key,s.guard);}
  used.add(upload);
  return Object.freeze({
    run(value){
      if(running||failed||disposed){const error=deny();fail(error);return rejected(error);}
      running=true;
      try{
        input=bytes(value);if(!input.equals(Buffer.from('%PDF-test')))throw deny();
        enter(()=>{
          for(const s of slots)if(!same(Object.getOwnPropertyDescriptor(upload,s.key),s.guard))throw deny();
          armed='write';Reflect.apply(guards[0],upload,[input,writeCallback]);
          if(failed)throw primary;
          if(starts!==1)throw deny(); // constructor's starter must already have associated the request
          armed='end';Reflect.apply(guards[1],upload,[endCallback]);armed=null;
        });
      }catch(error){armed=null;fail(error);}
      return result;
    },
    observeStart(promise){
      if(failed||disposed||!running||starts++||!types.isPromise(promise)||Object.getPrototypeOf(promise)!==Promise.prototype||Object.hasOwn(promise,'constructor')){
        const error=deny();fail(error);throw error;
      }
      started=true;
      const watcher=Reflect.apply(then,promise,[()=>{startSettled=true;complete();},error=>{startSettled=true;fail(error);}]);
      Reflect.apply(then,watcher,[undefined,error=>fail(error)]);
    },
    abort:fail,
    close(){
      if(disposed)return;
      if(!closed||(started&&!startSettled)){fail(deny());throw deny();}
      for(const s of slots)if(!same(Object.getOwnPropertyDescriptor(upload,s.key),s.guard)){restorationConflict=true;fail(deny());throw deny();}
      for(const s of slots){if(s.original)Object.defineProperty(upload,s.key,s.original);else delete upload[s.key];}
      for(const [event,fn]of [['error',onError],['finish',onFinish],['close',onClose]])Reflect.apply(off,upload,[event,fn]);disposed=true;
    },
    diagnostic:()=>Object.freeze({failed,running,starts,startSettled,writeCalls,endCalls,writeCallbacks,endCallbacks,
      writeReturn,finished,closed,disposed,notificationFailed,restorationConflict,hooksRestored:disposed,
      settled:closed&&(!started||startSettled),uploadClosureProven:false,...flags})
  });
}
