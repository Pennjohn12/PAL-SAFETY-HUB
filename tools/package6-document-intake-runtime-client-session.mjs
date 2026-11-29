// Parent-side source assembly for JR's exact existing IPC/report protocol.
// The future supervisor owns process launch, real stdout EOF and native ports.
// Importing or constructing this adapter never creates a process or pipe.
import {types} from 'node:util';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
import {createDocumentServerClientFinalDecoder} from './package6-document-server-client-final-report.mjs';
const denied=()=>Error('P6_INTAKE_CLIENT_SESSION_DENIED');
function field(value,name){
  for(let depth=0;value!==null&&depth<8;depth++,value=Object.getPrototypeOf(value)){
    if(!value||types.isProxy(value))throw denied();
    const d=Object.getOwnPropertyDescriptor(value,name);
    if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}
  }
  throw denied();
}
const exact=(value,names)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  JSON.stringify(Object.keys(value).sort())===JSON.stringify([...names].sort());
export function createDocumentIntakeClientSession({channel,server,nonce,processId,startedAtMs,assertOwnedProcess,now,setTimer,clearTimer}){
  const decoder=createDocumentServerClientFinalDecoder({nonce,processId,startedAtMs});
  const contract=createDocumentServerClientIntakeFixture({startedAtMs});
  if([assertOwnedProcess,now,setTimer,clearTimer].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  const association=Object.freeze({nonce,processId,startedAtMs});
  const methods=Object.fromEntries(['on','removeListener','listeners','send'].map(name=>[name,field(channel,name)]));
  const operations=Object.fromEntries(['takeServerReceipt','validate','close'].map(name=>[name,field(server,name)]));
  if([...Object.values(methods),...Object.values(operations)].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  const call=(name,...args)=>Reflect.apply(methods[name],channel,args);
  const invoke=(name,...args)=>Reflect.apply(operations[name],server,args);
  let phase='OPEN',unsafe=false,primary=null,next=0,sent=0,sendAttempts=0,active=false,validating=false,disconnected=false,eof=false,report,task,closing;
  const listeners=[],callbacks=new Set(),closure=[];
  function poison(code){unsafe=true;primary??=code;}
  function fail(code){poison(code);throw denied();}
  function scope(requireConnection=true){
    const stamp=now();if(unsafe||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=contract.manifest.notAfterMs||
      assertOwnedProcess(association)!==true||field(channel,'pid')!==processId)fail('ASSOCIATION');
    for(const [name,fn]of Object.entries(methods))if(field(channel,name)!==fn)fail('CHANNEL_CHANGED');
    for(const [name,fn]of Object.entries(operations))if(field(server,name)!==fn)fail('SERVER_CHANGED');
    for(const [name,fn]of listeners)if(call('listeners',name).filter(x=>x===fn).length!==1)fail('LISTENER_CHANGED');
    if(typeof field(channel,'connected')!=='boolean'||requireConnection&&!field(channel,'connected')||
      disconnected&&field(channel,'connected')!==false)fail('DISCONNECTED');
    return Math.min(15000,contract.manifest.notAfterMs-stamp);
  }
  function parse(encoded,handle){
    if(typeof encoded!=='string'||Buffer.byteLength(encoded)>512||handle!==undefined&&handle!==null)fail('REQUEST');
    let row;try{row=JSON.parse(encoded);}catch{fail('REQUEST');}
    if(!exact(row,['version','type','nonce','sequence','caseId'])||JSON.stringify(row)!==encoded||row.version!==1||
      row.type!=='TAKE_SERVER_RECEIPT'||row.nonce!==nonce||row.sequence!==next+1||row.caseId!==contract.cases[next]?.id)fail('REQUEST');
    return row;
  }
  function receipt(value,index){
    const names=['caseId','route','responseBytes','statusCode','nativeQualified'];
    const row=Object.fromEntries(names.map(name=>[name,field(value,name)])),expected=contract.cases[index];
    const status=index===6?504:[3,4,7].includes(index)?403:200;
    if(row.caseId!==expected.id||row.route!==expected.route||row.statusCode!==status||row.nativeQualified!==false||
      !Number.isSafeInteger(row.responseBytes)||row.responseBytes<1||row.responseBytes>65536)fail('RECEIPT');
    // Project only fixed public receipt fields, never arbitrary native diagnostics.
    return Object.freeze(row);
  }
  function message(encoded,handle){
    if(phase!=='OPEN'||unsafe||active||next>=8){poison('REQUEST_ORDER');return;}
    let row,wait;
    try{wait=scope();row=parse(encoded,handle);}catch{poison('REQUEST');return;}
    const index=next++;active=true;
    task=(async()=>{
      let timer,rejectSend;
      try{
        timer=setTimer(()=>{poison('TIMEOUT');rejectSend?.(denied());},wait);
        scope();
        const result=receipt(await invoke('takeServerReceipt',row.caseId),index);scope();
        const reply=JSON.stringify({version:1,type:'SERVER_RECEIPT',nonce,sequence:row.sequence,caseId:row.caseId,receipt:result});
        if(Buffer.byteLength(reply)>2048)fail('REPLY_CAP');
        await new Promise((resolve,reject)=>{
          rejectSend=reject;let returned=false,ack=false;const ticket={};callbacks.add(ticket);
          const complete=()=>{if(returned&&ack&&!unsafe)resolve();};
          const callback=error=>{
            if(!callbacks.delete(ticket)){poison('DUPLICATE_CALLBACK');reject(denied());return;}
            if(error||unsafe){poison(error?'SEND_FAILED':'LATE_CALLBACK');reject(denied());return;}
            try{scope(!disconnected);ack=true;complete();}catch{reject(denied());}
          };
          try{
            sendAttempts++;const accepted=call('send',reply,callback); // false is backpressure, never resend.
            if(typeof accepted!=='boolean')fail('SEND_RESULT');returned=true;complete();
          }catch{callbacks.delete(ticket);poison('SEND_THROW');reject(denied());}
        });
        scope(!disconnected);sent++;
      }catch{poison('RECEIPT_DISPATCH');}finally{try{clearTimer(timer);}catch{poison('TIMER_CLEAR');}finally{active=false;}}
    })();
  }
  function disconnect(){
    disconnected=true;
    // A receiver can finish the final reply before the sender's callback runs.
    // Retain that one pending acknowledgement; no EOF/validation/close is
    // accepted until it settles. Earlier disconnects remain terminal.
    const finalAckPending=next===8&&sendAttempts===8&&sent===7&&active&&callbacks.size===1;
    try{if(phase!=='OPEN'||next!==8||(!finalAckPending&&(sent!==8||active||callbacks.size))||field(channel,'connected')!==false)poison('EARLY_DISCONNECT');}
    catch{poison('DISCONNECT_SHAPE');}
  }
  function error(){poison('CHANNEL_ERROR');}
  scope();
  try{for(const [name,fn]of [['message',message],['disconnect',disconnect],['error',error]]){call('on',name,fn);listeners.push([name,fn]);}scope();}
  catch(error){for(const [name,fn]of listeners)call('removeListener',name,fn);throw error;}
  function pushOutput(chunk){try{scope(false);if(eof||phase!=='OPEN')fail('OUTPUT_ORDER');decoder.push(chunk);}catch{fail('OUTPUT');}}
  function finishOutput(){
    try{scope(false);if(eof||phase!=='OPEN'||!disconnected||active||callbacks.size||sent!==8)fail('EOF_ORDER');
      eof=true;report=decoder.finish();if(!report.sourceContractComplete||report.matchedCases!==8)fail('CLIENT_FAILED');return report;
    }catch{fail('OUTPUT');}
  }
  async function validate(){
    let owns=false;
    try{scope(false);if(phase!=='OPEN'||!eof||!report||active||callbacks.size||!disconnected||next!==8||sent!==8)fail('VALIDATE_ORDER');
      phase='VALIDATING';validating=true;owns=true;const result=await invoke('validate');scope(false);phase='VALIDATED';
      return Object.freeze({client:report,server:result,pairedReceipts:sent,nativeQualified:false,executionReady:false,
        ownershipCredit:false,cleanupReady:false,processShutdownProven:false});
    }catch{poison('VALIDATION');phase='FAILED';throw denied();}finally{if(owns)validating=false;}
  }
  function close(){
    if(closing)return closing;
    if(active||callbacks.size||!disconnected||validating)fail('CLOSURE_PENDING');
    closing=(async()=>{
      phase='CLOSING';
      for(const [name,fn]of listeners)try{call('removeListener',name,fn);if(call('listeners',name).includes(fn))throw denied();}
        catch{poison('CLOSURE');closure.push('LISTENER_REMOVE');}
      try{await invoke('close');}catch{poison('CLOSURE');closure.push('SERVER_CLOSE');}
      phase=closure.length?'UNCERTAIN':'CLOSED';if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});
    })();return closing;
  }
  return Object.freeze({pushOutput,finishOutput,validate,close,
    async settle(){await task;if(unsafe)throw denied();},
    diagnostic:()=>Object.freeze({phase,unsafe,primary,requests:next,sent,sendAttempts,active,validating,outstandingCallbacks:callbacks.size,
      disconnectObserved:disconnected,eof,closure:Object.freeze([...closure]),nativeQualified:false,executionReady:false,
      ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
