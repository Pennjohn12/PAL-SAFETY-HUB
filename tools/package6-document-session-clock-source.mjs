// Inert capability preparation for the EXISTING session transport lifecycle.
// No native timers, SDK, hooks or sockets are imported or started here. A future
// fresh host must attest Date, process.hrtime and node:timers before supplying
// them. Synthetic-port success never establishes native provenance.
import {types} from 'node:util';
const deny=()=>Error('P6_DOCUMENT_SESSION_CLOCK_DENIED');
const flags=Object.freeze({executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false});
function slot(owner,key){
  if(!owner||types.isProxy(owner))throw deny();
  const descriptor=Object.getOwnPropertyDescriptor(owner,key);
  if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function'||types.isProxy(descriptor.value))throw deny();
  return {owner,key,descriptor};
}
const same=(a,b)=>!!a&&['value','writable','enumerable','configurable'].every(k=>a[k]===b[k]);
export function createDocumentSessionClockOwner(input){
  if(!input||types.isProxy(input)||![Object.prototype,null].includes(Object.getPrototypeOf(input))||Reflect.ownKeys(input).length!==3)throw deny();
  const {wallClock,monotonicClock,timers}=Object.fromEntries(['wallClock','monotonicClock','timers'].map(k=>{
    const d=Object.getOwnPropertyDescriptor(input,k);if(!d||!Object.hasOwn(d,'value'))throw deny();return [k,d.value];
  }));
  const wall=slot(wallClock,'now'),mono=slot(monotonicClock,'bigint');
  const scheduleSlot=slot(timers,'setTimeout'),cancelSlot=slot(timers,'clearTimeout');
  const slots=[wall,mono,scheduleSlot,cancelSlot];
  let unsafe=false,primary=null,closed=false,reading=false,epoch=null,origin=null,last=null;
  let attempted=false,scheduling=false,delivering=false,canceling=false,cancelReentered=false,active=false,fired=false,cancelAttempted=false;
  let token=null,handle=null,callback=null,deadline=null;
  function fail(code){unsafe=true;primary??=code;throw deny();}
  function identities(){if(slots.some(s=>!same(Object.getOwnPropertyDescriptor(s.owner,s.key),s.descriptor)))fail('CAPABILITY_DRIFT');}
  function current(){if(unsafe||closed)throw deny();identities();}
  function now(){
    current();if(reading)fail('CLOCK_REENTRY');reading=true;
    try{
      const n=Reflect.apply(mono.descriptor.value,mono.owner,[]);current();
      if(typeof n!=='bigint'||n<0n||(last!==null&&n<last))fail('MONOTONIC_CLOCK');
      if(origin===null){
        const w=Reflect.apply(wall.descriptor.value,wall.owner,[]);current();
        if(!Number.isSafeInteger(w)||w<0)fail('WALL_CLOCK');epoch=w;origin=n;
      }
      last=n;const elapsed=(n-origin)/1000000n;
      if(elapsed>BigInt(Number.MAX_SAFE_INTEGER-epoch))fail('CLOCK_OVERFLOW');
      return epoch+Number(elapsed);
    }catch{fail('CLOCK_READ');}finally{reading=false;}
  }
  function schedule(fn,delay){
    current();if(attempted||typeof fn!=='function'||types.isProxy(fn)||!Number.isInteger(delay)||delay<1||delay>30000)fail('SCHEDULE_ORDER');
    attempted=true;deadline=now()+delay;if(!Number.isSafeInteger(deadline))fail('DEADLINE_OVERFLOW');
    callback=fn;token=Object.freeze({});active=true;scheduling=true;
    const deliver=()=>{
      // A duplicated/late callback must never reach transport after cancellation.
      if(fired||!active||cancelAttempted||closed){unsafe=true;primary??='LATE_CALLBACK';return;}
      if(scheduling){unsafe=true;primary??='SYNCHRONOUS_CALLBACK';return;}
      // Even a bad clock event must notify the owned transport once: its now()
      // check then fails and aborts its request/body instead of hanging forever.
      fired=true;active=false;delivering=true;
      try{current();if(now()<deadline)fail('EARLY_CALLBACK');}catch{unsafe=true;primary??='CLOCK_EVENT';}
      try{Reflect.apply(callback,undefined,[]);}catch{unsafe=true;primary??='CALLBACK_FAILED';}
      finally{delivering=false;}
    };
    try{
      handle=Reflect.apply(scheduleSlot.descriptor.value,scheduleSlot.owner,[deliver,delay]);
      if(handle===null||handle===undefined)fail('MISSING_HANDLE');
      identities();if(unsafe)throw deny();return token;
    }catch{fail('SCHEDULE_FAILED');}finally{scheduling=false;}
  }
  function cancel(value){
    // Cancellation remains available after failure, but only for our exact token
    // and original handle, and never through a replaced cancellation capability.
    if(closed||value!==token||!attempted||cancelAttempted||scheduling||handle===null||handle===undefined)fail('CANCEL_ORDER');
    cancelAttempted=true;identities();canceling=true;
    try{if(Reflect.apply(cancelSlot.descriptor.value,cancelSlot.owner,[handle])!==undefined)fail('CANCEL_RETURN');identities();if(closed||cancelReentered)fail('CANCEL_REENTRY');active=false;}
    catch{fail('CANCEL_FAILED');}finally{canceling=false;}
  }
  return Object.freeze({now,schedule,cancel,
    close(){if(canceling){cancelReentered=true;fail('CANCEL_PENDING');}if(closed){if(unsafe)throw deny();return;}if(reading||delivering||scheduling||active)fail('TIMER_PENDING');identities();closed=true;if(unsafe)throw deny();},
    diagnostic:()=>Object.freeze({...flags,unsafe,primary,closed,attempted,active,fired,cancelAttempted,
      nativeClockProvenance:false,processClosureProven:false})});
}
