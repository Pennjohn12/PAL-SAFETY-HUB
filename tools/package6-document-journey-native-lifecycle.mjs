// Injected-port ordering only: never imports SDKs, starts processes, or deletes.
// Receipts are model assertions, NOT native ownership/termination attestation.
// closeNative must preserve containment if activity/drain is uncertain; it may
// release hooks and close IO only after its owner establishes safe quiescence.
import {types} from 'node:util';
const names=['verifySources','startBackend','admitBackend','startNative','runFlow','recheckBackend','closeNative','verifyNativeStopped','closeBackend','proveStopped'];
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false});
const denied=()=>Error('P6_JOURNEY_NATIVE_LIFECYCLE_DENIED');
function exact(value,expected){
 if(!value||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==Object.keys(expected).length)throw denied();
 for(const [key,want] of Object.entries(expected)){const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value')||d.value!==want)throw denied();}
}
export function createDocumentJourneyNativeLifecycle(ports){
 if(!ports||types.isProxy(ports)||Reflect.ownKeys(ports).length!==names.length)throw denied();
 const p=Object.fromEntries(names.map(name=>{const d=Object.getOwnPropertyDescriptor(ports,name);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))throw denied();return[name,(...args)=>Reflect.apply(d.value,ports,args)];}));
 let used=false,busy=false,phase='PREPARED',primary=null,failed=false,backendAttempted=false,admitted=false,nativeAttempted=false,nativeStopped=false,backendStopped=false;
 const failures=[];
 function retain(stage,error){failed=true;if(!primary)primary=Object.freeze({stage,error});failures.push(Object.freeze({stage,error}));}
 function guard(){if(failed)throw denied();}
 async function step(name,...args){phase=name;const value=await p[name](...args);guard();return value;}
 async function run(){
  if(used){const error=denied();retain('ONE_USE',error);throw error;}
  used=true;busy=true;let backend,native,result;
  try{
   await step('verifySources');backendAttempted=true;backend=await step('startBackend');
   exact(await step('admitBackend',backend),{admitted:true});admitted=true;
   nativeAttempted=true;native=await step('startNative',backend);
   // runFlow owns runtime.validate: do not validate or replay the flow again.
   result=await step('runFlow',native,backend);
   await step('recheckBackend',backend,native);
  }catch(error){if(!failed)retain(phase,error);}
  // Closure has no retry. A failed native close/drain leaves the backend and
  // containment alone for the external owned-Job supervisor to stop together.
  if(nativeAttempted){
   try{phase='closeNative';exact(await p.closeNative(native),{closed:true});
    phase='verifyNativeStopped';exact(await p.verifyNativeStopped(native),{stopped:true,drained:true});nativeStopped=true;
   }catch(error){retain(phase,error);}
  }
  if(admitted&&(!nativeAttempted||nativeStopped)){
   try{phase='closeBackend';exact(await p.closeBackend(backend),{closed:true});
    phase='proveStopped';exact(await p.proveStopped(backend),{stopped:true});backendStopped=true;
   }catch(error){retain(phase,error);}
  }
  busy=false;phase=failed?'FAILED':'COMPLETE';
  return Object.freeze({ok:!failed,result:failed?undefined:result,primary,failures:Object.freeze([...failures]),
   jobStopRequired:backendAttempted&&!backendStopped,...flags});
 }
 return Object.freeze({run,diagnostic:()=>Object.freeze({used,busy,phase,failed,primary,backendAttempted,admitted,nativeAttempted,nativeStopped,backendStopped,...flags})});
}
