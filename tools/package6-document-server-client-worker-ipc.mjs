// Client-side preparation only. The endpoint and clock/timers are injected;
// importing this module does not create a process or use native IPC/network.
import {types} from 'node:util';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';

const denied=code=>Object.assign(Error('P6_DOCUMENT_CLIENT_IPC_'+code),{code});
function field(object,key){
  for(let depth=0;object!==null&&depth<8;depth++,object=Object.getPrototypeOf(object)){
    if(!object||types.isProxy(object))throw denied('SHAPE');
    const d=Object.getOwnPropertyDescriptor(object,key);
    if(d){if(!Object.hasOwn(d,'value'))throw denied('SHAPE');return d.value;}
  }
  throw denied('SHAPE');
}
const keys=(value,expected)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  JSON.stringify(Object.keys(value).sort())===JSON.stringify([...expected].sort());

export function createDocumentServerClientWorkerIpc({channel,nonce,startedAtMs,now,setTimer,clearTimer}){
  if(!/^[a-f0-9]{32}$/.test(nonce)||![now,setTimer,clearTimer].every(fn=>typeof fn==='function'))throw denied('SCOPE');
  const contract=createDocumentServerClientIntakeFixture({startedAtMs});
  const cases=contract.cases,deadline=contract.manifest.notAfterMs;
  const methods=Object.fromEntries(['on','removeListener','listeners','send','disconnect'].map(key=>[key,field(channel,key)]));
  if(Object.values(methods).some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied('SHAPE');
  const call=(key,...args)=>Reflect.apply(methods[key],channel,args);
  const connected=()=>{const value=field(channel,'connected');if(typeof value!=='boolean')throw denied('SHAPE');return value;};
  const remaining=()=>{const stamp=now();if(!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=deadline)throw denied('DEADLINE');return Math.min(15000,deadline-stamp);};
  remaining();if(!connected())throw denied('DISCONNECTED');
  let state='OPEN',next=0,pending=null,unsafe=false,disconnected=false,closePromise=null,closeResolve,closeReject,closeTimer;
  const failures=[],listeners=[],callbacks=new Set();
  function record(error){unsafe=true;const row={error,reported:false};failures.push(row);return row;}
  function rejectPending(row){
    if(!pending)return;
    const old=pending;pending=null;clearTimer(old.timer);row.reported=true;old.reject(row.error);
  }
  function poison(code){const row=record(denied(code));rejectPending(row);return row;}
  function stable(){
    for(const [key,value]of Object.entries(methods))if(field(channel,key)!==value)throw denied('CHANNEL_CHANGED');
    for(const [name,fn]of listeners)if(call('listeners',name).filter(value=>value===fn).length!==1)throw denied('LISTENER_CHANGED');
  }
  function parse(encoded,max,type,sequence){
    if(typeof encoded!=='string'||Buffer.byteLength(encoded)>max)throw denied('MESSAGE');
    let value;try{value=JSON.parse(encoded);}catch{throw denied('MESSAGE');}
    const expected=['version','type','nonce','sequence','caseId',...(type==='SERVER_RECEIPT'?['receipt']:[])];
    if(!keys(value,expected)||value.version!==1||value.type!==type||value.nonce!==nonce||value.sequence!==sequence||
      !Number.isInteger(sequence)||sequence<1||sequence>8||value.caseId!==cases[sequence-1].id)throw denied('MESSAGE');
    if(type==='SERVER_RECEIPT'){
      const r=value.receipt,item=cases[sequence-1],status=sequence===7?504:[4,5,8].includes(sequence)?403:200;
      if(!keys(r,['caseId','route','responseBytes','statusCode','nativeQualified'])||r.caseId!==item.id||r.route!==item.route||
        r.statusCode!==status||r.nativeQualified!==false||!Number.isSafeInteger(r.responseBytes)||r.responseBytes<1||r.responseBytes>65536)throw denied('RECEIPT');
    }
    return value;
  }
  function complete(row){
    if(pending!==row||!row.sent||!row.returned||row.reply===null||unsafe)return;
    try{stable();remaining();if(!connected())throw denied('DISCONNECTED');}
    catch(error){const failure=record(error);rejectPending(failure);return;}
    pending=null;clearTimer(row.timer);row.resolve(row.reply);
  }
  function message(encoded,handle){
    if(state!=='OPEN'||!pending||handle!==undefined&&handle!==null){poison('UNEXPECTED_MESSAGE');return;}
    const row=pending;
    try{stable();remaining();if(row.reply!==null)throw denied('DUPLICATE_REPLY');parse(encoded,2048,'SERVER_RECEIPT',row.sequence);row.reply=encoded;complete(row);}
    catch(error){const failure=record(error);rejectPending(failure);}
  }
  function finishClose(){
    if(state!=='CLOSING'||!disconnected)return;
    clearTimer(closeTimer);
    const errors=[];
    try{if(connected()||callbacks.size)errors.push(denied('CLOSURE_UNPROVEN'));}catch(error){errors.push(error);}
    // Remove only listeners installed by this adapter, never unrelated owners.
    for(const [name,fn]of listeners){try{call('removeListener',name,fn);if(call('listeners',name).includes(fn))throw denied('LISTENER_REMAINS');}catch(error){errors.push(error);}}
    const unseen=failures.filter(row=>!row.reported);for(const row of unseen)row.reported=true;
    errors.unshift(...unseen.map(row=>row.error));
    if(errors.length){unsafe=true;state='UNCLOSED';closeReject(new AggregateError(errors,'P6_DOCUMENT_CLIENT_IPC_CLOSURE_FAILED'));}
    else{state='CLOSED';closeResolve();}
  }
  function disconnect(){
    disconnected=true;
    if(state==='CLOSING'){finishClose();return;}
    poison('DISCONNECTED');
  }
  function channelError(){poison('CHANNEL_ERROR');}
  try{
    for(const [name,fn]of [['message',message],['disconnect',disconnect],['error',channelError]]){call('on',name,fn);listeners.push([name,fn]);}
    stable();
  }catch(error){for(const [name,fn]of listeners)call('removeListener',name,fn);throw error;}

  function request(encoded){
    try{
      if(state!=='OPEN'||unsafe||pending||next>=8)throw denied('REQUEST_STATE');
      stable();if(!connected())throw denied('DISCONNECTED');
      const wait=remaining(),sequence=next+1;parse(encoded,512,'TAKE_SERVER_RECEIPT',sequence);
      next++; // An attempted send consumes this sequence even if it fails.
      return new Promise((resolve,reject)=>{
        const row={sequence,resolve,reject,sent:false,returned:false,reply:null,timer:null};pending=row;
        row.timer=setTimer(()=>{const failure=record(denied('TIMEOUT'));if(pending===row)rejectPending(failure);},wait);
        const ticket={};callbacks.add(ticket);
        const sent=error=>{
          if(!callbacks.delete(ticket)){poison('DUPLICATE_SEND_CALLBACK');return;}
          if(error){const failure=record(denied('SEND_FAILED'));if(pending===row)rejectPending(failure);return;}
          if(state!=='OPEN'||pending!==row){poison('LATE_SEND_CALLBACK');return;}
          row.sent=true;complete(row);
        };
        try{
          // Node's false return means backpressure, not permission to resend.
          const accepted=call('send',encoded,sent);
          if(typeof accepted!=='boolean'){const failure=record(denied('SEND_RESULT'));rejectPending(failure);}
          else{row.returned=true;complete(row);}
        }catch(error){callbacks.delete(ticket);const failure=record(denied('SEND_THROW'));rejectPending(failure);}
      });
    }catch(error){const row=record(error);rejectPending(row);row.reported=true;return Promise.reject(error);}
  }
  function close(){
    if(closePromise)return closePromise;
    closePromise=new Promise((resolve,reject)=>{closeResolve=resolve;closeReject=reject;});
    state='CLOSING';
    if(pending){const row=record(denied('CLOSED_WITH_PENDING_REQUEST'));rejectPending(row);}
    let wait;
    try{stable();wait=remaining();}catch(error){record(error);wait=0;}
    // Native disconnection is only a future injected operation. Timeout never
    // fabricates disconnect or process/socket shutdown evidence.
    closeTimer=setTimer(()=>{
      if(state!=='CLOSING')return;
      state='UNCLOSED';const errors=failures.filter(row=>!row.reported).map(row=>row.error);
      errors.push(denied('DISCONNECT_UNPROVEN'));
      for(const [name,fn]of listeners)try{call('removeListener',name,fn);}catch(error){errors.push(error);}
      unsafe=true;closeReject(new AggregateError(errors,'P6_DOCUMENT_CLIENT_IPC_CLOSURE_FAILED'));
    },wait);
    try{if(disconnected){finishClose();}else if(!connected()){poison('DISCONNECT_EVENT_MISSING');}else call('disconnect');}
    catch(error){record(denied('DISCONNECT_THROW'));}
    return closePromise;
  }
  return Object.freeze({request,close,diagnostic:()=>Object.freeze({state,unsafe,attempted:next,pending:pending!==null,
    outstandingSendCallbacks:callbacks.size,disconnectObserved:disconnected,nativeQualified:false,executionReady:false,processShutdownProven:false})});
}
