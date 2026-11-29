// Temporary actor seed seam before canonical transport/witness installation.
// Firestore9.3.1 request(name,DTO,tag,retryCodes) synchronously calls options.
// GAX retry:null and grpc.enable_retries=0 reuse reviewed containment; native
// module/channel/backend/process provenance remains the qualified owner's duty.
import {types} from 'node:util';
import {captureDocumentCommitRequest,captureDocumentCommitResponse} from './package6-document-flow-runtime-witness-source.mjs';
const denied=()=>Error('P6_JOURNEY_ACTOR_BINDING_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function freezeDto(input){
 let nodes=0,strings=0;const stack=new Set();
 function clone(v,depth=0){
  if(++nodes>4096||depth>8)throw denied();
  if(typeof v==='string'){strings+=v.length;if(v.length>32768||strings>131072)throw denied();return v;}
  if(v===null||typeof v==='boolean'||typeof v==='number'&&Number.isFinite(v))return v;
  if(!v||types.isProxy(v)||stack.has(v))throw denied();stack.add(v);
  try{
   if(Array.isArray(v)){if(Object.getPrototypeOf(v)!==Array.prototype||v.length>8||Reflect.ownKeys(v).length!==v.length+1)throw denied();return Object.freeze(Array.from({length:v.length},(_,i)=>clone(own(v,String(i)),depth+1)));}
   if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length>16)throw denied();
   return Object.freeze(Object.fromEntries(Reflect.ownKeys(v).map(k=>{if(typeof k!=='string')throw denied();strings+=k.length;if(strings>131072)throw denied();return[k,clone(own(v,k),depth+1)];})));
  }finally{stack.delete(v);}
 }
 return clone(input);
}
function retryShape(v){if(v===undefined)return;if(types.isProxy(v)||!Array.isArray(v)||Object.getPrototypeOf(v)!==Array.prototype||v.length>17||Reflect.ownKeys(v).length!==v.length+1)throw denied();const seen=new Set();for(let i=0;i<v.length;i++){const n=own(v,String(i));if(!Number.isInteger(n)||n<0||n>16||seen.has(n))throw denied();seen.add(n);}}
export function installDocumentJourneyActorBinding({db,ledger,assertScope}){
 if(!db||types.isProxy(db)||typeof assertScope!=='function'||types.isProxy(assertScope))throw denied();
 const prototype=Object.getPrototypeOf(db);if(!prototype||types.isProxy(prototype))throw denied();
 const names=['request','createCallOptions','requestStream','_retry'],original={};
 for(const name of names){if(Object.hasOwn(db,name))throw denied();original[name]=own(prototype,name);if(typeof original[name]!=='function'||types.isProxy(original[name]))throw denied();}
 const settings=own(db,'_settings'),grpc=own(settings,'grpcOptions');if(own(grpc,'grpc.enable_retries')!==0)throw denied();
 const ports={};for(const name of ['beforeCommit','afterCommit','diagnostic']){const fn=own(ledger,name);if(typeof fn!=='function'||types.isProxy(fn))throw denied();ports[name]=(...args)=>Reflect.apply(fn,ledger,args);}
 const paths=own(ledger,'paths');if(types.isProxy(paths)||!Array.isArray(paths)||paths.length!==3||Reflect.ownKeys(paths).length!==4)throw denied();
 const allowed=Object.freeze([0,1,2].map(i=>own(paths,String(i))));if(allowed.some(p=>typeof p!=='string'||!/^users\/synthetic-[A-Za-z0-9_-]{1,100}$/.test(p))||new Set(allowed).size!==3)throw denied();
 const reads=new Map(),readPaths=new Set(),streams=new Set();let readPending=0,dispatchRead=null,readCalls=0,readPreparing=false;
 let pending=false,used=false,closed=false,unsafe=false,sent=false,resolved=false,restored=false,optionCalls=0,commitOptions=0;
 const fail=()=>{unsafe=true;throw denied();};
 function identity(){if(unsafe||closed||Object.getPrototypeOf(db)!==prototype||own(db,'_settings')!==settings||own(settings,'grpcOptions')!==grpc||own(grpc,'grpc.enable_retries')!==0)fail();for(const name of names)if(own(prototype,name)!==original[name]||own(db,name)!==hooks[name])fail();}
 function current(){identity();if(assertScope()!==true)fail();identity();}
 const hooks={
  createCallOptions(name,retryCodes){
   current();if(this!==db||retryCodes!==undefined||++optionCalls>7)fail();
   if(name==='commit'){if(!pending||!sent||++commitOptions!==1)fail();}
   else if(name==='batchGetDocuments'){if(!dispatchRead||dispatchRead.options)fail();dispatchRead.options=true;}
   else fail();
   const options=Reflect.apply(original.createCallOptions,db,[name]);current();
   if(!options||types.isProxy(options)||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==1||!Object.hasOwn(options,'otherArgs'))fail();
   const otherArgs=own(options,'otherArgs');return {otherArgs,retry:null,timeout:10000};
  },
  async request(...args){
   if(this!==db||pending||used||closed||readPending||streams.size||readCalls!==3)fail();pending=true;used=true;
   try{
    current();if(args.length!==4||args[0]!=='commit'||typeof args[2]!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(args[2]))fail();retryShape(args[3]);
    const captured=captureDocumentCommitRequest(args[1]).sha256,request=freezeDto(args[1]),token=ports.beforeCommit(request);current();
    // No callbacks between final raw DTO recheck and dispatch. Only the private
    // frozen snapshot reaches native request, never a caller-retained object.
    if(captureDocumentCommitRequest(args[1]).sha256!==captured||captureDocumentCommitRequest(request).sha256!==captured)fail();
    sent=true;const response=await Reflect.apply(original.request,db,['commit',request,args[2],undefined]);resolved=true;current();if(commitOptions!==1)fail();
    const responseDigest=captureDocumentCommitResponse(response);ports.afterCommit(token,response);current();
    if(captureDocumentCommitResponse(response)!==responseDigest||captureDocumentCommitRequest(request).sha256!==captured)fail();return response;
   }catch{unsafe=true;throw denied();}finally{pending=false;}
  },
  async _retry(name,tag,operation){
   const row=reads.get(tag);if(this!==db||arguments.length!==3||name!=='batchGetDocuments'||!row||row.attempted||typeof operation!=='function'||types.isProxy(operation))fail();
   row.attempted=true;current();
   // The retained _retry only adds retry/backoff. Call its supplied operation
   // once directly; no loop, delay, retry code or caller override is admitted.
   try{const value=await operation();row.stream=value;return value;}catch{unsafe=true;throw denied();}
  },
  async requestStream(name,bidirectional,request,tag){
   let owns=false,prepares=false,row;
   try{
    if(readPreparing||readPending||streams.size)fail();readPreparing=true;prepares=true;
    current();if(this!==db||arguments.length!==4||name!=='batchGetDocuments'||bidirectional!==false||pending||typeof tag!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(tag)||reads.has(tag)||dispatchRead||++readCalls>6)fail();
    const state=ports.diagnostic(),phase=own(state,'phase');current();
    if(!['READING_ABSENCE','VALIDATING'].includes(phase)||own(state,'unsafe')!==false||own(state,'busy')!==true)fail();
    const raw=freezeDto(request);if(Reflect.ownKeys(raw).length!==2||own(raw,'database')!=='projects/pal-safety-hub-staging/databases/(default)')fail();
    const documents=own(raw,'documents');if(!Array.isArray(documents)||documents.length!==1)fail();
    const full=documents[0],prefix='projects/pal-safety-hub-staging/databases/(default)/documents/',path=typeof full==='string'&&full.startsWith(prefix)?full.slice(prefix.length):'';
    if(!allowed.includes(path)||readPaths.has(phase+':'+path))fail();readPaths.add(phase+':'+path);
    row={options:false,attempted:false,stream:null};reads.set(tag,row);readPending++;owns=true;dispatchRead=row;
    let task;try{task=Reflect.apply(original.requestStream,db,[name,false,raw,tag]);}finally{dispatchRead=null;}
    const stream=await task;if(!row.options||!row.attempted||row.stream!==stream)fail();
    const field=(v,k)=>{for(let p=v,n=0;p&&n++<8;p=Object.getPrototypeOf(p)){if(types.isProxy(p))fail();if(Object.hasOwn(p,k))return own(p,k);}fail();};
    const once=field(stream,'once'),remove=field(stream,'removeListener');if(typeof once!=='function'||types.isProxy(once)||typeof remove!=='function'||types.isProxy(remove))fail();
    const tracked={stream};streams.add(tracked);let ended=false,settled=false;
    const settle=()=>{if(settled)return;settled=true;streams.delete(tracked);for(const [event,fn]of [['end',end],['close',close],['error',error]])Reflect.apply(remove,stream,[event,fn]);};
    function end(){ended=true;settle();}function close(){if(!ended)unsafe=true;settle();}function error(){unsafe=true;settle();}
    for(const [event,fn]of [['end',end],['close',close],['error',error]])Reflect.apply(once,stream,[event,fn]);current();return stream;
   }catch{unsafe=true;throw denied();}finally{if(owns)readPending--;if(prepares)readPreparing=false;}
  }
 };
 for(const name of names)Object.defineProperty(db,name,{value:hooks[name],configurable:true,writable:false});
 return Object.freeze({
  close(){
   if(closed)return;if(pending||readPreparing||readPending||streams.size)fail();
   try{
    current();const state=ports.diagnostic();
    if(own(state,'phase')!=='VALIDATED'||own(state,'unsafe')!==false||own(state,'pending')!==false||own(state,'busy')!==false||own(state,'closed')!==false||!sent||!resolved||commitOptions!==1||optionCalls!==7||readCalls!==6)fail();
    identity();for(const name of names)if(Object.getOwnPropertyDescriptor(db,name)?.configurable!==true)fail();
    for(const name of names)delete db[name];restored=true;closed=true;
   }catch{unsafe=true;closed=true;throw denied();} // retain poison hooks until owner terminates client
  },diagnostic:()=>Object.freeze({pending,used,closed,unsafe,sent,resolved,restored,optionCalls,readCalls,readPending,openStreams:streams.size,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})
 });
}
